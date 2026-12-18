"""SecureVault v5.0 — password-protected authenticated file storage."""
from __future__ import annotations

import csv
import hashlib
import os
import queue
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = "5.0"
MAGIC = b"SVLT\x05\x00\x00\x01"  # v5, format/KDF profile 1
SALT_SIZE, NONCE_SIZE, TAG_SIZE = 16, 12, 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
CHUNK_SIZE = 1024 * 1024
MAX_DATA = (1 << 36) - 32  # GCM per-message plaintext limit
DATA_DIR = Path.home() / ".securevault"
DB_FILE = DATA_DIR / "audit_v5.sqlite3"


class VaultError(Exception):
    """An expected vault operation failure."""


class Cancelled(VaultError):
    pass


@dataclass(frozen=True)
class Result:
    output: Path | None
    sha256: str  # encrypted container fingerprint
    size: int    # plaintext bytes


def derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password or len(password) > 1024:
        raise VaultError("Enter a password of 1–1024 characters.")
    if len(salt) != SALT_SIZE:
        raise VaultError("Invalid salt.")
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode("utf-8"))


def read_legacy_key(path: Path) -> bytes:
    with open(path, "rb") as file:
        key = file.read(33)
    if len(key) != 32:
        raise VaultError("The original master.key must contain exactly 32 bytes. It was not changed.")
    return key


def check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise Cancelled("Operation cancelled.")


def report(progress, done, total):
    if progress is not None:
        progress(done, total)


def input_size(file):
    info = os.fstat(file.fileno())
    if not stat.S_ISREG(info.st_mode):
        raise VaultError("Only ordinary files are supported.")
    return info.st_size


@contextmanager
def staged_file(directory: Path):
    """Private staging file, always unlinked on ordinary success/failure."""
    directory = Path(directory)
    fd, name = tempfile.mkstemp(prefix=".securevault-", suffix=".part", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            yield stream, path
    finally:
        path.unlink(missing_ok=True)


def publish(staged: Path, desired: Path) -> Path:
    """Atomically publish a complete file without replacing an existing name."""
    desired = Path(desired)
    for i in range(10000):
        candidate = desired if i == 0 else desired.with_name(f"{desired.stem} ({i}){desired.suffix}")
        try:
            os.link(staged, candidate)
            return candidate
        except FileExistsError:
            continue
        except OSError as exc:
            raise VaultError(f"Cannot safely create output (hard-link support required): {exc}") from exc
    raise VaultError("Too many output filename conflicts.")


def encrypt_file(source, desired, password, progress=None, cancel=None) -> Result:
    """Encrypt to a new .svault file. Never change or delete the source."""
    source, desired = Path(source), Path(desired)
    if len(password) < 12:
        raise VaultError("Use a password of at least 12 characters; a longer random passphrase is better.")
    check_cancel(cancel)
    salt, nonce = secrets.token_bytes(SALT_SIZE), secrets.token_bytes(NONCE_SIZE)
    header = MAGIC + salt + nonce
    key = derive_key(password, salt)
    check_cancel(cancel)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(header)
    digest = hashlib.sha256(header)
    with source.open("rb") as fin:
        size = input_size(fin)
        if size > MAX_DATA:
            raise VaultError("File exceeds the single-message AES-GCM size limit (about 64 GiB).")
        with staged_file(desired.parent) as (fout, temp):
            fout.write(header)
            done = 0
            report(progress, 0, size)
            while done < size:
                check_cancel(cancel)
                chunk = fin.read(min(CHUNK_SIZE, size - done))
                if not chunk:
                    raise VaultError("Input changed or was truncated during encryption.")
                encrypted = cipher.update(chunk)
                fout.write(encrypted)
                digest.update(encrypted)
                done += len(chunk)
                report(progress, done, size)
            if fin.read(1):
                raise VaultError("Input grew during encryption.")
            tail = cipher.finalize()
            fout.write(tail + cipher.tag)
            digest.update(tail + cipher.tag)
            fout.flush()
            os.fsync(fout.fileno())
            fout.close()
            check_cancel(cancel)
            output = publish(temp, desired)
        report(progress, size, size)
    return Result(output, digest.hexdigest(), size)


def _decrypt_stream(fin, fout, password, legacy_key, progress, cancel):
    length = input_size(fin)
    if length < (NONCE_SIZE if legacy_key is not None else HEADER_SIZE) + TAG_SIZE:
        raise VaultError("Encrypted file is truncated.")
    if legacy_key is not None:
        if len(legacy_key) != 32:
            raise VaultError("Invalid legacy key length.")
        header = fin.read(NONCE_SIZE)
        if len(header) != NONCE_SIZE:
            raise VaultError("Legacy file is truncated.")
        if header.startswith(MAGIC):
            raise VaultError("Use the v5 decryption mode for SecureVault files.")
        nonce, key, aad = header, legacy_key, None
        overhead = NONCE_SIZE + TAG_SIZE
    else:
        header = fin.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE or not header.startswith(MAGIC):
            raise VaultError("Not a supported v5 file. For v4.1 .enc files, use legacy mode.")
        nonce = header[-NONCE_SIZE:]
        key = derive_key(password, header[len(MAGIC):len(MAGIC) + SALT_SIZE])
        aad = header
        overhead = HEADER_SIZE + TAG_SIZE
    if length < overhead or length - overhead > MAX_DATA:
        raise VaultError("Invalid encrypted file size.")
    check_cancel(cancel)
    # Feed ciphertext from the same open handle, then authenticate its trailing tag.
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    if aad is not None:
        cipher.authenticate_additional_data(aad)
    digest = hashlib.sha256(header)
    total = length - overhead
    done = 0
    report(progress, 0, total)
    try:
        while done < total:
            check_cancel(cancel)
            chunk = fin.read(min(CHUNK_SIZE, total - done))
            if not chunk:
                raise VaultError("Ciphertext is truncated.")
            digest.update(chunk)
            plaintext = cipher.update(chunk)
            if fout is not None:
                fout.write(plaintext)  # private staging only; never published before tag check
            done += len(chunk)
            report(progress, done, total)
        tag = fin.read(TAG_SIZE)
        if len(tag) != TAG_SIZE or fin.read(1):
            raise VaultError("Ciphertext size changed or authentication tag is missing.")
        tail = cipher.finalize_with_tag(tag)
        if fout is not None:
            fout.write(tail)
        digest.update(tag)
    except InvalidTag as exc:
        raise VaultError("Authentication failed: incorrect password/key or damaged or modified file.") from exc
    check_cancel(cancel)
    report(progress, total, total)
    return digest.hexdigest(), total


def decrypt_file(source, desired, password=None, *, legacy_key=None, progress=None, cancel=None) -> Result:
    source, desired = Path(source), Path(desired)
    check_cancel(cancel)
    with source.open("rb") as fin, staged_file(desired.parent) as (fout, temp):
        digest, size = _decrypt_stream(fin, fout, password, legacy_key, progress, cancel)
        fout.flush()
        os.fsync(fout.fileno())
        fout.close()
        check_cancel(cancel)
        output = publish(temp, desired)
    return Result(output, digest, size)


def verify_file(source, password=None, *, legacy_key=None, progress=None, cancel=None) -> Result:
    """Authenticate the whole container without writing any plaintext to disk."""
    check_cancel(cancel)
    with Path(source).open("rb") as fin:
        digest, size = _decrypt_stream(fin, None, password, legacy_key, progress, cancel)
    return Result(None, digest, size)


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(CHUNK_SIZE), b""):
            digest.update(block)
    return digest.hexdigest()


# Separate v5 database: legacy metadata remains untouched.
class AuditLog:
    def __init__(self, path=DB_FILE):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
                operation TEXT NOT NULL, filename TEXT NOT NULL,
                result TEXT NOT NULL, bytes INTEGER, sha256 TEXT)""")
        if os.name != "nt":
            self.path.chmod(0o600)

    def add(self, operation, filename, status, result=None):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO audit(timestamp,operation,filename,result,bytes,sha256) VALUES (?,?,?,?,?,?)",
                       (timestamp, operation, filename, status,
                        result.size if result else None, result.sha256 if result else None))

    def rows(self, query=""):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("""SELECT timestamp,operation,filename,result,bytes,sha256 FROM audit
                WHERE instr(lower(filename || ' ' || operation || ' ' || result || ' ' || coalesce(sha256,'')),lower(?)) > 0
                OR ? = '' ORDER BY id DESC""", (query, query)).fetchall()


def csv_safe(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


def export_csv(path, rows):
    with staged_file(Path(path).parent) as (stream, temp):
        # csv requires a text stream; open the already-created staging file.
        stream.close()
        with temp.open("w", newline="", encoding="utf-8-sig") as out:
            writer = csv.writer(out)
            writer.writerow(("Timestamp UTC", "Operation", "Filename", "Result", "Bytes", "Container SHA-256"))
            writer.writerows([csv_safe(value) for value in row] for row in rows)
            out.flush()
            os.fsync(out.fileno())
        return publish(temp, Path(path))


def human_size(number):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if number < 1024 or unit == "TiB":
            return f"{number:.1f} {unit}"
        number /= 1024


def output_name(source, operation):
    if operation == "Encrypt":
        return source.name + ".svault"
    suffix = ".enc" if operation.startswith("Legacy") else ".svault"
    return source.name[:-len(suffix)] if source.name.lower().endswith(suffix) and len(source.name) > len(suffix) else source.name + ".decrypted"


def collect_files(folder, operation, cancel=None):
    suffix = ".enc" if operation.startswith("Legacy") else ".svault"
    paths = []
    def fail(error):
        raise error
    for directory, dirs, files in os.walk(folder, followlinks=False, onerror=fail):
        check_cancel(cancel)
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(files):
            check_cancel(cancel)
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file() or name.startswith(".securevault-"):
                continue
            if operation == "Encrypt" and (name.lower().endswith((".svault", ".enc")) or name == "master.key"):
                continue
            if operation != "Encrypt" and not name.lower().endswith(suffix):
                continue
            paths.append(path)
    return paths


# Tk is imported only when starting the graphical application.
def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog

    class SecureVaultApp:
        def __init__(self, root):
            self.root = root
            self.events = queue.Queue()
            self.cancel = threading.Event()
            self.busy = False
            self.files = []
            self.folder = None
            self.audit = AuditLog()
            root.title("SecureVault v5.0")
            root.geometry("850x610")
            root.minsize(720, 530)
            root.configure(bg="#101722")
            style = ttk.Style(root)
            style.theme_use("clam")
            style.configure(".", background="#101722", foreground="#e6edf5", font=("Segoe UI", 10))
            style.configure("TButton", background="#243447", foreground="#f1f5f9", padding=8)
            style.map("TButton", background=[("active", "#34516c"), ("disabled", "#1b2634")], foreground=[("disabled", "#8a99ab")])
            style.configure("Accent.TButton", background="#167d75", foreground="white", padding=9)
            style.map("Accent.TButton", background=[("active", "#209b8f"), ("disabled", "#1b2634")])
            style.configure("TCombobox", fieldbackground="#243447", foreground="#e6edf5", arrowcolor="#e6edf5")
            style.map("TCombobox", fieldbackground=[("readonly", "#243447")], foreground=[("readonly", "#e6edf5")])
            style.configure("TProgressbar", troughcolor="#243447", background="#20b7a7", thickness=14)
            style.configure("Treeview", background="#182435", fieldbackground="#182435", foreground="#e6edf5", rowheight=27)
            style.configure("Treeview.Heading", background="#243447", foreground="#e6edf5")
            style.map("Treeview", background=[("selected", "#167d75")])
            style.configure("TEntry", fieldbackground="#243447", foreground="#e6edf5", insertcolor="white")
            body = ttk.Frame(root, padding=24)
            body.pack(fill="both", expand=True)
            ttk.Label(body, text="SecureVault", font=("Segoe UI", 26, "bold")).pack(anchor="w")
            ttk.Label(body, text="AES-256-GCM   •   Password-protected file encryption   •   v5.0", foreground="#92a9bd").pack(anchor="w", pady=(0, 18))
            top = ttk.Frame(body)
            top.pack(fill="x")
            self.operation = tk.StringVar(value="Encrypt")
            self.mode = ttk.Combobox(top, textvariable=self.operation, values=("Encrypt", "Decrypt", "Verify", "Legacy decrypt", "Legacy verify"), state="readonly", width=22)
            self.mode.pack(side="left")
            self.file_button = ttk.Button(top, text="Select files", command=self.choose_files)
            self.file_button.pack(side="left", padx=8)
            self.folder_button = ttk.Button(top, text="Select folder", command=self.choose_folder)
            self.folder_button.pack(side="left")
            self.log_button = ttk.Button(top, text="Audit log", command=self.show_logs)
            self.log_button.pack(side="right")
            self.selection = tk.StringVar(value="No files selected")
            ttk.Label(body, textvariable=self.selection, wraplength=720).pack(anchor="w", pady=(16, 5))
            list_frame = ttk.Frame(body)
            list_frame.pack(fill="both", expand=True, pady=(0, 12))
            self.listbox = tk.Listbox(list_frame, bg="#182435", fg="#e6edf5", selectbackground="#167d75", highlightthickness=0, relief="flat", height=7, font=("Segoe UI", 10))
            list_y = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
            list_x = ttk.Scrollbar(list_frame, orient="horizontal", command=self.listbox.xview)
            self.listbox.configure(yscrollcommand=list_y.set, xscrollcommand=list_x.set)
            list_y.pack(side="right", fill="y")
            list_x.pack(side="bottom", fill="x")
            self.listbox.pack(fill="both", expand=True)
            controls = ttk.Frame(body)
            controls.pack(fill="x")
            self.start_button = ttk.Button(controls, text="Start operation", style="Accent.TButton", command=self.start)
            self.start_button.pack(side="left")
            self.cancel_button = ttk.Button(controls, text="Cancel", command=self.request_cancel, state="disabled")
            self.cancel_button.pack(side="left", padx=8)
            self.status = tk.StringVar(value="Ready")
            ttk.Label(body, textvariable=self.status, wraplength=730).pack(anchor="w", pady=(16, 4))
            self.bar = ttk.Progressbar(body, maximum=100)
            self.bar.pack(fill="x")
            self.detail = tk.StringVar(value="Original files are never deleted or overwritten.")
            ttk.Label(body, textvariable=self.detail, foreground="#92a9bd", wraplength=730).pack(anchor="w", pady=8)
            root.protocol("WM_DELETE_WINDOW", self.close)
            root.after(80, self.poll)

        def choose_files(self):
            paths = filedialog.askopenfilenames(parent=self.root, title="Select input files")
            if paths:
                self.files, self.folder = list(map(Path, paths)), None
                self.selection.set(f"{len(paths)} file(s) selected")
                self.listbox.delete(0, tk.END)
                for path in self.files:
                    self.listbox.insert(tk.END, str(path))

        def choose_folder(self):
            folder = filedialog.askdirectory(parent=self.root, title="Select input folder")
            if folder:
                self.files, self.folder = [], Path(folder)
                self.selection.set("Folder selected • includes matching files in subfolders")
                self.listbox.delete(0, tk.END)
                self.listbox.insert(tk.END, folder)

        def set_busy(self, value):
            self.busy = value
            for widget in (self.file_button, self.folder_button, self.start_button, self.log_button):
                widget.configure(state="disabled" if value else "normal")
            self.mode.configure(state="disabled" if value else "readonly")
            self.cancel_button.configure(state="normal" if value else "disabled")

        def start(self):
            if self.busy or not (self.files or self.folder):
                if not self.busy:
                    messagebox.showwarning("No input", "Select files or a folder first.", parent=self.root)
                return
            op = self.operation.get()
            destination = None
            if op not in ("Verify", "Legacy verify"):
                target = filedialog.askdirectory(parent=self.root, title="Choose output folder (must support hard links)")
                if not target:
                    return
                destination = Path(target)
            password, key = None, None
            if op.startswith("Legacy"):
                filename = filedialog.askopenfilename(parent=self.root, title="Select your original v4.1 master.key", filetypes=[("Key files", "*.key"), ("All files", "*")])
                if not filename:
                    return
                try:
                    key = read_legacy_key(Path(filename))
                except (OSError, VaultError) as exc:
                    messagebox.showerror("Legacy key", str(exc), parent=self.root)
                    return
            else:
                password = simpledialog.askstring("Password", "Enter your password (at least 12 characters for encryption):", show="*", parent=self.root)
                if password is None:
                    return
                if not password or len(password) > 1024 or (op == "Encrypt" and len(password) < 12):
                    messagebox.showwarning("Password", "Use 12–1024 characters for encryption; a nonempty password for recovery.", parent=self.root)
                    return
                if op == "Encrypt":
                    again = simpledialog.askstring("Confirm password", "Re-enter your password. There is no password reset.", show="*", parent=self.root)
                    if again != password:
                        messagebox.showwarning("Password", "Passwords did not match.", parent=self.root)
                        return
            self.cancel.clear()
            self.set_busy(True)
            self.status.set("Preparing files…")
            self.detail.set("Keep the application open until the operation completes.")
            self.bar["value"] = 0
            threading.Thread(target=self.worker, args=(op, list(self.files), self.folder, destination, password, key), daemon=False).start()

        def worker(self, op, files, folder, destination, password, key):
            # Only this queue crosses from the worker to Tk's main thread.
            outcomes = []
            try:
                if folder:
                    files = collect_files(folder, op, self.cancel)
                if not files:
                    raise VaultError("No matching files found.")
                for index, source in enumerate(files, 1):
                    check_cancel(self.cancel)
                    started, last = time.monotonic(), 0.0
                    self.events.put(("progress", index, len(files), source.name, 0, 0, 0, "Deriving key / preparing"))
                    def progress(done, total):
                        nonlocal last
                        now = time.monotonic()
                        if now - last < 0.15 and done != total:
                            return
                        last = now
                        speed = done / max(now - started, .001)
                        eta = int((total - done) / speed) if speed else 0
                        self.events.put(("progress", index, len(files), source.name, done, total, speed, f"ETA {eta}s"))
                    result, status, detail = None, "SUCCESS", ""
                    try:
                        if source.is_symlink():
                            raise VaultError("Symbolic links are not accepted.")
                        if op == "Encrypt":
                            result = encrypt_file(source, destination / output_name(source, op), password, progress, self.cancel)
                        elif op in ("Verify", "Legacy verify"):
                            result = verify_file(source, password, legacy_key=key, progress=progress, cancel=self.cancel)
                        else:
                            result = decrypt_file(source, destination / output_name(source, op), password, legacy_key=key, progress=progress, cancel=self.cancel)
                        detail = f"{result.output or 'Authenticated'} | SHA-256: {result.sha256}"
                    except Cancelled as exc:
                        status, detail = "CANCELLED", str(exc)
                    except Exception as exc:
                        status, detail = "FAILED", str(exc)
                    try:
                        self.audit.add(op, source.name, status, result)
                    except Exception as exc:
                        detail += f" | Audit not saved: {exc}"
                    outcomes.append((status, source.name, detail))
                    self.events.put(("item", status, source.name, detail))
                    if status == "CANCELLED":
                        break
            except Cancelled as exc:
                outcomes.append(("CANCELLED", "Batch", str(exc)))
            except Exception as exc:
                outcomes.append(("FAILED", "Batch", str(exc)))
            finally:
                self.events.put(("done", outcomes))

        def poll(self):
            try:
                while True:
                    event = self.events.get_nowait()
                    if event[0] == "progress":
                        _, i, count, name, done, total, speed, eta = event
                        pct = 100 * done / total if total else 0
                        self.bar["value"] = pct
                        self.status.set(f"File {i}/{count} • {name} • {pct:.1f}%")
                        self.detail.set(f"{human_size(done)} / {human_size(total)} • {human_size(speed)}/s • {eta}")
                    elif event[0] == "item":
                        _, status, name, detail = event
                        self.listbox.insert(tk.END, f"{status}: {name} — {detail}")
                        self.listbox.see(tk.END)
                    elif event[0] == "done":
                        outcomes = event[1]
                        self.set_busy(False)
                        ok = sum(x[0] == "SUCCESS" for x in outcomes)
                        failed = sum(x[0] == "FAILED" for x in outcomes)
                        cancelled = sum(x[0] == "CANCELLED" for x in outcomes)
                        self.status.set(f"Finished • {ok} succeeded • {failed} failed • {cancelled} cancelled")
                        self.bar["value"] = 100 if ok and not (failed or cancelled) else 0
                        self.detail.set("Review the batch results above. Original files remain unchanged.")
            except queue.Empty:
                pass
            self.root.after(80, self.poll)

        def request_cancel(self):
            self.cancel.set()
            self.cancel_button.configure(state="disabled")
            self.status.set("Cancellation requested… waiting for current step")

        def close(self):
            if self.busy:
                if messagebox.askyesno("Operation running", "Cancel the batch? Wait for cleanup before closing.", parent=self.root):
                    self.request_cancel()
                return
            self.root.destroy()

        def show_logs(self):
            window = tk.Toplevel(self.root)
            window.title("SecureVault — Audit log")
            window.geometry("1050x470")
            window.configure(bg="#101722")
            toolbar = ttk.Frame(window, padding=10)
            toolbar.pack(fill="x")
            query = tk.StringVar()
            ttk.Label(toolbar, text="Search").pack(side="left")
            ttk.Entry(toolbar, textvariable=query, width=35).pack(side="left", padx=8)
            frame = ttk.Frame(window, padding=10)
            frame.pack(fill="both", expand=True)
            columns = ("Time (UTC)", "Action", "Filename", "Result", "Bytes", "SHA-256 (container)")
            tree = ttk.Treeview(frame, columns=columns, show="headings")
            for name, width in zip(columns, (195, 105, 200, 90, 100, 460)):
                tree.heading(name, text=name)
                tree.column(name, width=width, stretch=False)
            y = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
            x = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
            tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
            y.pack(side="right", fill="y")
            x.pack(side="bottom", fill="x")
            tree.pack(fill="both", expand=True)
            def refresh():
                try:
                    rows = self.audit.rows(query.get())
                    tree.delete(*tree.get_children())
                    for row in rows:
                        tree.insert("", tk.END, values=tuple("" if v is None else v for v in row))
                except Exception as exc:
                    messagebox.showerror("Audit log", str(exc), parent=window)
            def save():
                path = filedialog.asksaveasfilename(parent=window, defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="securevault_audit.csv")
                if path:
                    try:
                        actual = export_csv(path, self.audit.rows(query.get()))
                        messagebox.showinfo("Export complete", str(actual), parent=window)
                    except Exception as exc:
                        messagebox.showerror("Export failed", str(exc), parent=window)
            ttk.Button(toolbar, text="Search / refresh", command=refresh).pack(side="left")
            ttk.Button(toolbar, text="Export results", command=save).pack(side="right")
            refresh()

    root = tk.Tk()
    try:
        SecureVaultApp(root)
    except Exception as exc:
        messagebox.showerror("SecureVault startup failed", str(exc), parent=root)
        root.destroy()
        return
    root.mainloop()


if __name__ == "__main__":
    main()
