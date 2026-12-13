//! Count caller-thread allocations separately from the timed runs.
mod traffic;

fn main() {
    println!(
        "{:<36} {:>10} {:>10} {:>14}",
        "operation", "alloc/op", "realloc/op", "bytes/op"
    );
    traffic::run();
}

fn bench(name: &str, n: usize, _bytes: usize, mut f: impl FnMut()) {
    for _ in 0..100.min(n) {
        f();
    }
    let n = n.min(100);
    counter::COUNT.set(Some([0; 3]));
    for _ in 0..n {
        f();
    }
    let [alloc, realloc, bytes] = counter::COUNT
        .replace(None)
        .unwrap()
        .map(|v| v as f64 / n as f64);
    println!("{name:<36} {alloc:10.2} {realloc:10.2} {bytes:14.2}");
}

mod counter {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };
    struct Counter;
    #[global_allocator]
    static A: Counter = Counter;
    thread_local! {
        pub static COUNT: Cell<Option<[usize; 3]>> = const { Cell::new(None) };
    }

    fn record(kind: usize, size: usize) {
        COUNT.with(|c| {
            if let Some(mut a) = c.get() {
                a[kind] = a[kind].wrapping_add(1);
                a[2] = a[2].wrapping_add(size);
                c.set(Some(a));
            }
        });
    }
    // SAFETY: System handles every operation with the original pointer,
    // layout and size. Counting uses only constant-initialized, non-allocating
    // thread-local storage and cannot unwind.
    unsafe impl GlobalAlloc for Counter {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            record(0, l.size());
            unsafe { System.alloc(l) }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            record(0, l.size());
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            record(1, n);
            unsafe { System.realloc(p, l, n) }
        }
    }
}
