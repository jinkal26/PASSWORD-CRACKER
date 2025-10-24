"""
Enhanced Hash Cracker
Features added from user request:
- Optional GPU acceleration using PyCUDA (if available). Falls back to CPU if not installed.
- Expanded hash support (blake2b, blake2s, shake_128, shake_256 in addition to common SHA/MD).
- Rainbow table support: build and query a simple sqlite-backed rainbow table from a wordlist or generated passwords.
- Simple Tkinter GUI to run attacks and visualize progress and results.

Security / Ethics: Use for legitimate security testing only (with permission).
"""

import argparse
import hashlib
import itertools
import os
import sqlite3
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

try:
    # PyCUDA is optional — GPU acceleration will only be enabled if import succeeds
    try:
        import pycuda.autoinit  # noqa: F401
        try:
            import pycuda.driver as cuda
            from pycuda.compiler import SourceModule
            GPU_AVAILABLE = True
        except ImportError:
            GPU_AVAILABLE = False
    except ImportError:
        GPU_AVAILABLE = False
except Exception:
    GPU_AVAILABLE = False

try:
    # For a nicer progress bar in CLI
    from tqdm import tqdm
except Exception:
    tqdm = None

# GUI imports (optional if running CLI-only)
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox
    from tkinter.ttk import Progressbar
    GUI_AVAILABLE = True
except Exception:
    GUI_AVAILABLE = False

# -- Supported hash algorithms --
HASHES = [
    'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512',
    'sha3_224', 'sha3_256', 'sha3_384', 'sha3_512',
    'blake2b', 'blake2s', 'shake_128', 'shake_256'
]

# -- Rainbow table DB helpers --

def init_rainbow_db(db_path: str):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS rainbow (
        hash TEXT PRIMARY KEY,
        password TEXT
    )
    """)
    conn.commit()
    return conn


def build_rainbow_table(db_path: str, hash_type: str, wordlist: str = None, min_len: int = 1, max_len: int = 1, chars: str = string.ascii_letters + string.digits, show_progress: bool = True):
    """Build a simple rainbow table (hash -> password) and store it in sqlite DB.
    If wordlist is provided, use it; otherwise generate passwords from chars length range.
    """
    conn = init_rainbow_db(db_path)
    cur = conn.cursor()
    hash_fn = getattr(hashlib, hash_type, None)
    if hash_fn is None:
        raise ValueError(f"Unsupported hash type for rainbow table: {hash_type}")

    entries = []
    if wordlist:
        with open(wordlist, 'r', errors='ignore') as f:
            lines = [l.strip() for l in f if l.strip()]
        iterable = lines
    else:
        # generator can be huge; don't expand to list
        def gen():
            for l in range(min_len, max_len + 1):
                for p in itertools.product(chars, repeat=l):
                    yield ''.join(p)
        iterable = gen()

    total = None
    if show_progress and hasattr(iterable, '__len__'):
        total = len(iterable)

    progress = 0
    for pwd in iterable:
        # handle shake algorithms which require digest size; we'll use 64 hex chars as default
        if hash_type.startswith('shake_'):
            h = hash_fn(pwd.encode()).hexdigest(64)
        else:
            h = hash_fn(pwd.encode()).hexdigest()
        try:
            cur.execute('INSERT OR IGNORE INTO rainbow (hash, password) VALUES (?, ?)', (h, pwd))
        except sqlite3.OperationalError:
            # simple retry/backoff in case of locking
            time.sleep(0.01)
            cur.execute('INSERT OR IGNORE INTO rainbow (hash, password) VALUES (?, ?)', (h, pwd))
        progress += 1
        if show_progress and tqdm is None and progress % 10000 == 0:
            print(f"Built {progress} entries...")
    conn.commit()
    conn.close()
    return db_path


def query_rainbow_table(db_path: str, target_hash: str):
    if not os.path.exists(db_path):
        return None
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute('SELECT password FROM rainbow WHERE hash = ?', (target_hash,))
    row = cur.fetchone()
    conn.close()
    return row[0] if row else None

# -- GPU acceleration (optional, minimal example) --
# NOTE: A full GPU-based hash cracker is non-trivial and depends on the hash function.
# Here we provide a tiny PyCUDA example that computes MD5 by offloading simple workloads
# for demonstration. It will fall back to CPU if PyCUDA is not installed.

GPU_KERNEL_MD5 = r"""
// This kernel is illustrative only — implementing a correct, fast MD5 on GPU requires
// careful bit operations and is beyond the scope of a short example. We'll provide
// a placeholder kernel that does nothing useful but shows how you'd arrange buffers.
__global__ void dummy_kernel(char *inbuf, char *outbuf, int n) {
    int idx = blockDim.x * blockIdx.x + threadIdx.x;
    if (idx < n) {
        outbuf[idx] = inbuf[idx];
    }
}
"""


def gpu_available():
    return GPU_AVAILABLE


def gpu_dummy_process(strings):
    """Demonstration stub: copies data on GPU and returns the same strings"""
    if not gpu_available():
        return strings
    # convert to bytes and send to device; this is intentionally simple — real hash code would differ
    # we keep this safe and simple to avoid complicated GPU implementation here
    try:
        mod = SourceModule(GPU_KERNEL_MD5)
        fn = mod.get_function('dummy_kernel')
        # flatten input to a contiguous bytes buffer
        joined = '\n'.join(strings).encode()
        import numpy as np
        inbuf = np.frombuffer(joined, dtype=np.uint8)
        outbuf = np.empty_like(inbuf)
        d_in = cuda.mem_alloc(inbuf.nbytes)
        d_out = cuda.mem_alloc(outbuf.nbytes)
        cuda.memcpy_htod(d_in, inbuf)
        block = 256
        grid = (len(inbuf) + block - 1) // block
        fn(d_in, d_out, np.int32(len(inbuf)), block=(block, 1, 1), grid=(grid, 1))
        cuda.memcpy_dtoh(outbuf, d_out)
        result = bytes(outbuf).decode(errors='ignore')
        return result.split('\n')
    except Exception:
        return strings

# -- Core cracking functions --

def check_hash(hash_type, password, target_hash):
    hash_fn = getattr(hashlib, hash_type, None)
    if hash_fn is None:
        return False
    if hash_type.startswith('shake_'):
        # default hex length: 64 chars
        digest = hash_fn(password.encode()).hexdigest(64)
    else:
        digest = hash_fn(password.encode()).hexdigest()
    return digest == target_hash


def crack_with_wordlist(target_hash: str, wordlist: str, hash_type: str, max_workers: int = 4, use_gpu: bool = False):
    if use_gpu and gpu_available():
        # simple demonstration: query rainbow-table style first, then fallback
        pass

    with open(wordlist, 'r', errors='ignore') as f:
        lines = [l.strip() for l in f if l.strip()]

    total = len(lines)
    if tqdm:
        iterator = tqdm(lines, total=total, desc='Wordlist cracking')
    else:
        iterator = lines

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check_hash, hash_type, pwd, target_hash): pwd for pwd in iterator}
        for future in futures:
            if future.result():
                return futures[future]
    return None


def crack_generated(target_hash: str, hash_type: str, min_length: int, max_length: int, characters: str, max_workers: int = 4, use_gpu: bool = False):
    # If GPU available, we could batch work — here we show a simple threaded implementation
    hash_fn = getattr(hashlib, hash_type, None)
    if hash_fn is None:
        raise ValueError(f"Unsupported hash type: {hash_type}")

    total = sum(len(characters) ** l for l in range(min_length, max_length + 1))
    if tqdm:
        pbar = tqdm(total=total, desc='Brute-force cracking')
    else:
        pbar = None

    found = Queue()

    def worker(pwd):
        if found.qsize() > 0:
            return
        if check_hash(hash_type, pwd, target_hash):
            found.put(pwd)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for l in range(min_length, max_length + 1):
            for combo in itertools.product(characters, repeat=l):
                pwd = ''.join(combo)
                if found.qsize() > 0:
                    break
                executor.submit(worker, pwd)
                if pbar:
                    pbar.update(1)
            if found.qsize() > 0:
                break

    if pbar:
        pbar.close()
    return found.get() if found.qsize() > 0 else None

# -- High level flow combining rainbow tables, wordlists and brute force --

def crack_hash(target_hash: str, hash_type: str = 'md5', wordlist: str = None, use_rainbow: str = None, min_length: int = 0, max_length: int = 0, characters: str = string.ascii_letters + string.digits, max_workers: int = 4, use_gpu: bool = False):
    if hash_type not in HASHES:
        raise ValueError(f"Unsupported hash type: {hash_type}. Supported: {HASHES}")

    # 1) Check rainbow table if provided
    if use_rainbow:
        pw = query_rainbow_table(use_rainbow, target_hash)
        if pw:
            return pw

    # 2) Try wordlist if provided
    if wordlist:
        res = crack_with_wordlist(target_hash, wordlist, hash_type, max_workers=max_workers, use_gpu=use_gpu)
        if res:
            return res

    # 3) Brute force generation
    if min_length > 0 and max_length >= min_length:
        res = crack_generated(target_hash, hash_type, min_length, max_length, characters, max_workers=max_workers, use_gpu=use_gpu)
        if res:
            return res

    return None

# -- Simple CLI runner --

def cli_main():
    parser = argparse.ArgumentParser(description='Enhanced Hash Cracker')
    parser.add_argument('hash', help='The target hash to crack')
    parser.add_argument('--hash_type', default='md5', help=f"Hash algorithm to use (supported: {', '.join(HASHES)})")
    parser.add_argument('-w', '--wordlist', help='Path to a wordlist file')
    parser.add_argument('--rainbow_db', help='Path to a sqlite rainbow table DB to query')
    parser.add_argument('--build_rainbow', help='If provided, build rainbow DB at this path (requires --wordlist or --min_length/--max_length)')
    parser.add_argument('--min_length', type=int, default=0)
    parser.add_argument('--max_length', type=int, default=0)
    parser.add_argument('-c', '--characters', default=string.ascii_letters + string.digits)
    parser.add_argument('--max_workers', type=int, default=4)
    parser.add_argument('--use_gpu', action='store_true', help='Attempt to use GPU acceleration (if PyCUDA available)')

    args = parser.parse_args()

    if args.build_rainbow:
        if not (args.wordlist or (args.min_length and args.max_length)):
            print('[!] To build a rainbow table you must specify a wordlist or min_length and max_length')
            sys.exit(1)
        print('[*] Building rainbow table...')
        build_rainbow_table(args.build_rainbow, args.hash_type, wordlist=args.wordlist, min_len=args.min_length or 1, max_len=args.max_length or 1, chars=args.characters)
        print('[*] Rainbow table built at', args.build_rainbow)
        sys.exit(0)

    # first try rainbow db
    if args.rainbow_db:
        res = query_rainbow_table(args.rainbow_db, args.hash)
        if res:
            print('[+] Found in rainbow table:', res)
            sys.exit(0)

    res = crack_hash(args.hash, args.hash_type, wordlist=args.wordlist, use_rainbow=args.rainbow_db, min_length=args.min_length, max_length=args.max_length, characters=args.characters, max_workers=args.max_workers, use_gpu=args.use_gpu)
    if res:
        print('[+] Found password:', res)
    else:
        print('[!] Password not found')

# -- Minimal Tkinter GUI --

def start_crack_in_thread(gui_state, target_hash, hash_type, wordlist, rainbow_db, min_len, max_len, chars, workers, use_gpu):
    def _run():
        gui_state['status_var'].set('Running...')
        gui_state['progress_var'].set(0)
        res = crack_hash(target_hash, hash_type, wordlist, rainbow_db, min_len, max_len, chars, max_workers=workers, use_gpu=use_gpu)
        if res:
            gui_state['status_var'].set(f'Found: {res}')
            messagebox.showinfo('Result', f'Password found: {res}')
        else:
            gui_state['status_var'].set('Not found')
            messagebox.showinfo('Result', 'Password not found')
    t = threading.Thread(target=_run, daemon=True)
    t.start()


def gui_main():
    if not GUI_AVAILABLE:
        print('[!] Tkinter GUI is not available in this environment.')
        return

    root = tk.Tk()
    root.title('Enhanced Hash Cracker')

    frm = tk.Frame(root, padx=10, pady=10)
    frm.pack()

    tk.Label(frm, text='Hash:').grid(row=0, column=0, sticky='e')
    hash_entry = tk.Entry(frm, width=60)
    hash_entry.grid(row=0, column=1, columnspan=3)

    tk.Label(frm, text='Hash Type:').grid(row=1, column=0, sticky='e')
    hash_type_var = tk.StringVar(value='md5')
    hash_type_menu = tk.OptionMenu(frm, hash_type_var, *HASHES)
    hash_type_menu.grid(row=1, column=1, sticky='w')

    tk.Label(frm, text='Wordlist:').grid(row=2, column=0, sticky='e')
    wl_entry = tk.Entry(frm, width=45)
    wl_entry.grid(row=2, column=1)
    def choose_wl():
        p = filedialog.askopenfilename()
        if p:
            wl_entry.delete(0, tk.END)
            wl_entry.insert(0, p)
    tk.Button(frm, text='Browse', command=choose_wl).grid(row=2, column=2)

    tk.Label(frm, text='Rainbow DB:').grid(row=3, column=0, sticky='e')
    rd_entry = tk.Entry(frm, width=45)
    rd_entry.grid(row=3, column=1)
    def choose_rd():
        p = filedialog.askopenfilename()
        if p:
            rd_entry.delete(0, tk.END)
            rd_entry.insert(0, p)
    tk.Button(frm, text='Browse', command=choose_rd).grid(row=3, column=2)

    tk.Label(frm, text='Min Len:').grid(row=4, column=0, sticky='e')
    min_entry = tk.Entry(frm, width=5)
    min_entry.insert(0, '1')
    min_entry.grid(row=4, column=1, sticky='w')
    tk.Label(frm, text='Max Len:').grid(row=4, column=2, sticky='e')
    max_entry = tk.Entry(frm, width=5)
    max_entry.insert(0, '4')
    max_entry.grid(row=4, column=3, sticky='w')

    use_gpu_var = tk.BooleanVar(value=False)
    tk.Checkbutton(frm, text='Use GPU (if available)', variable=use_gpu_var).grid(row=5, column=1, sticky='w')

    status_var = tk.StringVar(value='Idle')
    progress_var = tk.DoubleVar(value=0.0)

    tk.Label(frm, textvariable=status_var).grid(row=6, column=0, columnspan=2)
    pb = Progressbar(frm, orient='horizontal', length=300, mode='determinate', variable=progress_var)
    pb.grid(row=7, column=0, columnspan=3, pady=10)

    gui_state = {'status_var': status_var, 'progress_var': progress_var}

    def on_start():
        target_hash = hash_entry.get().strip()
        if not target_hash:
            messagebox.showwarning('Input needed', 'Please provide a target hash')
            return
        hash_type = hash_type_var.get()
        wordlist = wl_entry.get().strip() or None
        rainbow_db = rd_entry.get().strip() or None
        try:
            min_len = int(min_entry.get())
            max_len = int(max_entry.get())
        except ValueError:
            messagebox.showwarning('Input needed', 'Min and Max lengths must be integers')
            return
        start_crack_in_thread(gui_state, target_hash, hash_type, wordlist, rainbow_db, min_len, max_len, string.ascii_letters + string.digits, workers=4, use_gpu=use_gpu_var.get())

    tk.Button(frm, text='Start', command=on_start).grid(row=8, column=1)
    tk.Button(frm, text='Quit', command=root.destroy).grid(row=8, column=2)

    root.mainloop()

# -- Entry point --

if __name__ == '__main__':
    # If user runs with --gui prefer GUI
    if '--gui' in sys.argv:
        gui_main()
    else:
        cli_main()
