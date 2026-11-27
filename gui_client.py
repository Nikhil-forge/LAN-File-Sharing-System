"""
gui_client.py - Stage 4: Tkinter GUI client.

Run:  python gui_client.py

It reuses the SAME networking code as the CLI (client.Client + protocol.py).
Rule that keeps the window responsive: every network operation runs in a
background thread, and the thread talks to the window ONLY through a queue
(Tkinter widgets must only be touched from the main thread).
Only one operation runs at a time (buttons are disabled while busy), because
all operations share one socket.
"""
import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import protocol as P
from client import DEFAULT_CERT, Client


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024


class App:
    def __init__(self, root):
        self.root = root
        root.title("LAN File Share")
        root.geometry("760x460")
        self.client = None
        self.username = None
        self.busy = False
        self.events = queue.Queue()          # worker thread -> GUI thread
        self.status = tk.StringVar(value="Not connected")

        # status bar is shared by both screens
        ttk.Label(root, textvariable=self.status, relief="sunken", anchor="w"
                  ).pack(side="bottom", fill="x")
        self.container = ttk.Frame(root, padding=10)
        self.container.pack(fill="both", expand=True)

        self.build_login()
        self.root.after(100, self.poll_events)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------ background work helper
    def run_bg(self, work, done):
        """Run work() in a thread. When finished, done(result, error) is called
        in the GUI thread. work() may call self.report_progress(done, total)."""
        if self.busy:
            return
        self.set_busy(True)

        def target():
            try:
                self.events.put(("done", done, work(), None))
            except Exception as e:           # network errors, bad files, ...
                self.events.put(("done", done, None, e))
        threading.Thread(target=target, daemon=True).start()

    def report_progress(self, done, total):      # called from the worker thread
        self.events.put(("progress", done, total))

    def poll_events(self):
        """Runs in the GUI thread every 100 ms and handles queued events."""
        try:
            while True:
                ev = self.events.get_nowait()
                if ev[0] == "progress":
                    _, done, total = ev
                    if hasattr(self, "progress"):
                        self.progress["value"] = 100 if total == 0 else done * 100 / total
                else:
                    _, callback, result, error = ev
                    self.set_busy(False)
                    callback(result, error)
        except queue.Empty:
            pass
        self.root.after(100, self.poll_events)

    def set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for name in ("login_btn", "register_btn", "upload_btn", "download_btn",
                     "delete_btn", "refresh_btn"):
            w = getattr(self, name, None)
            if w is not None and w.winfo_exists():
                w.config(state=state)

    def connection_lost(self, error):
        """Network failed: drop the connection and go back to the login screen."""
        messagebox.showerror("Connection problem", str(error))
        self.client = None
        self.username = None
        self.status.set("Disconnected")
        self.build_login()

    # ------------------------------------------------------- login screen
    def clear(self):
        for w in self.container.winfo_children():
            w.destroy()

    def build_login(self):
        self.clear()
        self.progress = None
        f = ttk.Frame(self.container)
        f.place(relx=0.5, rely=0.45, anchor="center")
        self.v_host = tk.StringVar(value="127.0.0.1")
        self.v_port = tk.StringVar(value="5000")
        self.v_cert = tk.StringVar(value=DEFAULT_CERT)
        self.v_user = tk.StringVar()
        self.v_pass = tk.StringVar()
        rows = [("Server IP", self.v_host, ""), ("Port", self.v_port, ""),
                ("Certificate", self.v_cert, ""), ("Username", self.v_user, ""),
                ("Password", self.v_pass, "*")]
        for i, (label, var, show) in enumerate(rows):
            ttk.Label(f, text=label).grid(row=i, column=0, sticky="e", padx=5, pady=3)
            ttk.Entry(f, textvariable=var, show=show, width=34
                      ).grid(row=i, column=1, pady=3)
        btns = ttk.Frame(f)
        btns.grid(row=len(rows), column=0, columnspan=2, pady=10)
        self.login_btn = ttk.Button(btns, text="Login", command=self.do_login)
        self.login_btn.pack(side="left", padx=5)
        self.register_btn = ttk.Button(btns, text="Register", command=self.do_register)
        self.register_btn.pack(side="left", padx=5)

    def ensure_connected(self):
        """Connect if needed (runs in the worker thread). Returns the Client."""
        if self.client is None:
            self.client = Client(self.v_host.get().strip(), int(self.v_port.get()),
                                 self.v_cert.get().strip())
        return self.client

    def do_login(self):
        user, pw = self.v_user.get().strip(), self.v_pass.get()
        self.status.set("Connecting...")

        def work():
            return self.ensure_connected().login(user, pw)

        def done(resp, err):
            if err:
                self.client = None
                self.status.set("Could not connect: %s" % err)
                return
            if resp["status"] == P.OK:
                self.username = user
                self.status.set("Logged in as %s" % user)
                self.build_main()
                self.refresh()
            else:
                self.status.set("%s: %s" % (resp["status"], resp.get("message", "")))
        self.run_bg(work, done)

    def do_register(self):
        user, pw = self.v_user.get().strip(), self.v_pass.get()
        self.status.set("Connecting...")

        def work():
            return self.ensure_connected().register(user, pw)

        def done(resp, err):
            if err:
                self.client = None
                self.status.set("Could not connect: %s" % err)
            elif resp["status"] == P.OK:
                self.status.set("Registered. Now click Login.")
            else:
                self.status.set("%s: %s" % (resp["status"], resp.get("message", "")))
        self.run_bg(work, done)

    # -------------------------------------------------------- main screen
    def build_main(self):
        self.clear()
        top = ttk.Frame(self.container)
        top.pack(fill="x", pady=(0, 6))
        self.upload_btn = ttk.Button(top, text="Upload", command=self.do_upload)
        self.download_btn = ttk.Button(top, text="Download", command=self.do_download)
        self.delete_btn = ttk.Button(top, text="Delete", command=self.do_delete)
        self.refresh_btn = ttk.Button(top, text="Refresh", command=self.refresh)
        for b in (self.upload_btn, self.download_btn, self.delete_btn, self.refresh_btn):
            b.pack(side="left", padx=3)
        ttk.Label(top, text="User: %s" % self.username).pack(side="right")

        cols = ("name", "size", "owner", "date")
        self.tree = ttk.Treeview(self.container, columns=cols, show="headings",
                                 selectmode="browse")
        for col, title, width in (("name", "Name", 300), ("size", "Size", 90),
                                  ("owner", "Owner", 110), ("date", "Date", 160)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)

        self.progress = ttk.Progressbar(self.container, maximum=100)
        self.progress.pack(fill="x", pady=6)

    def selected_name(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Select a file", "Please select a file in the table first.")
            return None
        return self.tree.item(sel[0])["values"][0]

    def after_network(self, err):
        """Common error handling: returns True if there was a connection error."""
        if err is not None:
            self.connection_lost(err)
            return True
        return False

    def refresh(self):
        self.status.set("Loading file list...")

        def work():
            return self.client.list_files()

        def done(result, err):
            if self.after_network(err):
                return
            hdr, files = result
            if hdr["status"] != P.OK:
                self.status.set("%s: %s" % (hdr["status"], hdr.get("message", "")))
                return
            self.tree.delete(*self.tree.get_children())
            for f in files:
                self.tree.insert("", "end", values=(
                    f["name"], human_size(f["size"]), f.get("owner", ""),
                    f.get("uploaded", "")))
            self.status.set("%d file(s)" % len(files))
        self.run_bg(work, done)

    def do_upload(self):
        path = filedialog.askopenfilename(title="Choose a file to upload")
        if not path:
            return
        self.progress["value"] = 0
        self.status.set("Uploading %s..." % os.path.basename(path))

        def work():
            return self.client.upload(path, self.report_progress)

        def done(resp, err):
            if self.after_network(err):
                return
            self.status.set("%s: %s" % (resp["status"], resp.get("message", "")))
            self.refresh()
        self.run_bg(work, done)

    def do_download(self):
        name = self.selected_name()
        if name is None:
            return
        dest = filedialog.asksaveasfilename(title="Save as", initialfile=name)
        if not dest:
            return
        self.progress["value"] = 0
        self.status.set("Downloading %s..." % name)

        def work():
            return self.client.download(name, dest, self.report_progress)

        def done(resp, err):
            if self.after_network(err):
                return
            self.status.set("%s: %s" % (resp["status"], resp.get("message", "")))
        self.run_bg(work, done)

    def do_delete(self):
        name = self.selected_name()
        if name is None:
            return
        if not messagebox.askyesno("Delete", "Delete '%s'?" % name):
            return
        self.status.set("Deleting %s..." % name)

        def work():
            return self.client.delete(name)

        def done(resp, err):
            if self.after_network(err):
                return
            self.status.set("%s: %s" % (resp["status"], resp.get("message", "")))
            if resp["status"] == P.OK:
                self.refresh()
        self.run_bg(work, done)

    def on_close(self):
        if self.client is not None:
            threading.Thread(target=self.client.quit, daemon=True).start()
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
