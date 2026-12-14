//! Global allocator for ciphertext buffers.
//!
//! Measured (2026-12-14, n = 2^22, ell = 2, from Node): with glibc's default allocator, large ops spend
//! most of their time in page faults. Results are freed late (when the JS garbage collector runs their
//! finalizers), so every op writes fresh pages, and glibc gives freed memory back to the OS. mul took
//! 27-31 ms; with memory retained and transparent huge pages (via GLIBC_TUNABLES) it took 14.8 ms, and
//! add went from 17.7 to 10.9 ms. Tunables can't be set from inside an addon, so this allocator does the same:
//! - allocations >= 32 KiB come from 2 MiB-aligned chunks marked MADV_HUGEPAGE;
//! - they are rounded up to a power of two and kept on per-class free lists when freed (reused, never
//!   returned to the OS: memory use stays at the peak);
//! - everything else goes to the system allocator.
//! Set FHE_POOL=0 in the environment to disable (read once, at the first large allocation).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};

const MIN_SHIFT: u32 = 15; // 32 KiB
const MAX_SHIFT: u32 = 30; // 1 GiB; larger goes to the system allocator
const CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize;
const CHUNK: usize = 32 << 20; // refill granularity (or one block, if larger)
const HUGE: usize = 2 << 20;

pub struct Pool;
struct Class { lock: AtomicBool, head: AtomicPtr<u8> }
#[allow(clippy::declare_interior_mutable_const)]
const EMPTY: Class = Class { lock: AtomicBool::new(false), head: AtomicPtr::new(std::ptr::null_mut()) };
static FREE: [Class; CLASSES] = [EMPTY; CLASSES];
static ENABLED: AtomicU8 = AtomicU8::new(2); // 2 = not yet read

fn enabled() -> bool {
    match ENABLED.load(Ordering::Relaxed) {
        0 => false, 1 => true,
        _ => { // no allocation here: getenv returns a pointer into the environment
            let v = unsafe { libc::getenv(b"FHE_POOL\0".as_ptr() as *const libc::c_char) };
            let on = v.is_null() || unsafe { *v } != b'0' as libc::c_char;
            ENABLED.store(on as u8, Ordering::Relaxed); on }
    }
}
fn class_of(l: &Layout) -> Option<usize> {
    if l.size() < (1 << MIN_SHIFT) || l.align() > 4096 { return None }
    let shift = usize::BITS - (l.size() - 1).leading_zeros(); // ceil(log2 size)
    if shift > MAX_SHIFT { return None }
    Some((shift.max(MIN_SHIFT) - MIN_SHIFT) as usize)
}
struct Guard<'a>(&'a AtomicBool);
impl<'a> Guard<'a> {
    fn new(l: &'a AtomicBool) -> Self { while l.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() { std::hint::spin_loop() } Guard(l) }
}
impl Drop for Guard<'_> { fn drop(&mut self) { self.0.store(false, Ordering::Release) } }

unsafe fn push(c: &Class, p: *mut u8) { let _g = Guard::new(&c.lock); *(p as *mut *mut u8) = c.head.load(Ordering::Relaxed); c.head.store(p, Ordering::Relaxed); }
unsafe fn pop(c: &Class) -> *mut u8 {
    let _g = Guard::new(&c.lock); let p = c.head.load(Ordering::Relaxed);
    if !p.is_null() { c.head.store(*(p as *mut *mut u8), Ordering::Relaxed) } p
}
/// Map a fresh 2 MiB-aligned region, ask for huge pages, and put all but one block on the free list.
unsafe fn refill(ci: usize) -> *mut u8 {
    let bs = 1usize << (ci as u32 + MIN_SHIFT); let len = CHUNK.max(bs);
    let raw = libc::mmap(std::ptr::null_mut(), len + HUGE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
    if raw == libc::MAP_FAILED { return std::ptr::null_mut() }
    let base = ((raw as usize + HUGE - 1) & !(HUGE - 1)) as *mut u8;
    // unmap the unaligned slack on both sides
    let head = base as usize - raw as usize; if head > 0 { libc::munmap(raw, head); }
    let tail = HUGE - head; if tail > 0 { libc::munmap(base.add(len) as *mut libc::c_void, tail); }
    libc::madvise(base as *mut libc::c_void, len, libc::MADV_HUGEPAGE);
    for k in 1..len / bs { push(&FREE[ci], base.add(k * bs)) }
    base
}
unsafe impl GlobalAlloc for Pool {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match class_of(&l) {
            Some(ci) if enabled() => { let p = pop(&FREE[ci]); if !p.is_null() { p } else { refill(ci) } }
            _ => System.alloc(l),
        }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        match class_of(&l) {
            Some(_) if enabled() => { let p = self.alloc(l); if !p.is_null() { std::ptr::write_bytes(p, 0, l.size()) } p }
            _ => System.alloc_zeroed(l),
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // ENABLED is fixed after the first large allocation, so a block's origin is decided by its layout alone
        match class_of(&l) { Some(ci) if ENABLED.load(Ordering::Relaxed) == 1 => push(&FREE[ci], p), _ => System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        let nl = Layout::from_size_align_unchecked(new_size, l.align());
        match (class_of(&l), class_of(&nl)) {
            (None, None) => System.realloc(p, l, new_size),
            (Some(a), Some(b)) if a == b && ENABLED.load(Ordering::Relaxed) == 1 => p, // same block size: nothing to do
            _ => { let q = self.alloc(nl); if !q.is_null() { std::ptr::copy_nonoverlapping(p, q, l.size().min(new_size)); self.dealloc(p, l) } q }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn classes() {
        assert_eq!(class_of(&Layout::from_size_align(1000, 8).unwrap()), None);
        assert_eq!(class_of(&Layout::from_size_align(1 << 15, 4).unwrap()), Some(0));
        assert_eq!(class_of(&Layout::from_size_align((1 << 16) + 1, 4).unwrap()), Some(2));
        assert_eq!(class_of(&Layout::from_size_align(1 << 31, 4).unwrap()), None);
    }
    #[test] fn reuse_and_threads() {
        let hs: Vec<_> = (0..8).map(|t| std::thread::spawn(move || {
            for r in 0..200 { let v: Vec<u32> = vec![t * 1000 + r; 16384 + (r as usize % 3) * 9000]; assert!(v.iter().all(|&x| x == t * 1000 + r)); }
        })).collect();
        for h in hs { h.join().unwrap() }
        let a: Vec<u64> = vec![7; 1 << 20]; let mut b = a.clone(); b.resize(1 << 21, 9); assert_eq!(b[(1 << 20) - 1], 7); assert_eq!(b[1 << 20], 9);
    }
}
