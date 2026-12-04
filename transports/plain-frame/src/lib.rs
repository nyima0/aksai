#![cfg_attr(target_arch = "wasm32", no_std)]

use core::ptr;
use core::slice;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
const HEAP_SIZE: usize = 1024 * 1024; // 1 MiB

#[repr(C, align(8))]
struct AlignedHeap([u8; HEAP_SIZE]);

static mut HEAP: AlignedHeap = AlignedHeap([0; HEAP_SIZE]);
static mut HEAD: *mut BlockHeader = ptr::null_mut();

#[repr(C)]
struct BlockHeader {
    size: usize,
    free: bool,
    next: *mut BlockHeader,
}

const HEADER_SIZE: usize = core::mem::size_of::<BlockHeader>();

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

unsafe fn ensure_init() {
    if HEAD.is_null() {
        let base = ptr::addr_of_mut!(HEAP.0) as *mut u8;
        let header = base as *mut BlockHeader;
        (*header).size = HEAP_SIZE - HEADER_SIZE;
        (*header).free = true;
        (*header).next = ptr::null_mut();
        HEAD = header;
    }
}

#[no_mangle]
pub extern "C" fn aksai_alloc(len: i32) -> i32 {
    if len < 0 {
        return 0;
    }
    let req_size = align_up((len as usize).max(1), 8);

    unsafe {
        ensure_init();
        let mut curr = HEAD;
        while !curr.is_null() {
            if (*curr).free && (*curr).size >= req_size {
                if (*curr).size >= req_size + HEADER_SIZE + 8 {
                    let next_addr = (curr as usize) + HEADER_SIZE + req_size;
                    let new_block = next_addr as *mut BlockHeader;
                    (*new_block).size = (*curr).size - req_size - HEADER_SIZE;
                    (*new_block).free = true;
                    (*new_block).next = (*curr).next;

                    (*curr).size = req_size;
                    (*curr).next = new_block;
                }
                (*curr).free = false;
                return ((curr as usize) + HEADER_SIZE) as i32;
            }
            curr = (*curr).next;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn aksai_dealloc(ptr_i32: i32, _len: i32) {
    if ptr_i32 <= 0 {
        return;
    }
    let addr = ptr_i32 as usize;
    unsafe {
        let base = ptr::addr_of!(HEAP.0) as usize;
        if addr < base + HEADER_SIZE || addr >= base + HEAP_SIZE {
            return;
        }
        let block = (addr - HEADER_SIZE) as *mut BlockHeader;
        (*block).free = true;

        // Coalesce adjacent free blocks
        let mut curr = HEAD;
        while !curr.is_null() {
            let next = (*curr).next;
            if (*curr).free && !next.is_null() && (*next).free {
                (*curr).size += HEADER_SIZE + (*next).size;
                (*curr).next = (*next).next;
                continue;
            }
            curr = next;
        }
    }
}

#[inline]
unsafe fn write_i32_le(ptr: i32, val: i32) {
    let dst = ptr as *mut u8;
    let bytes = val.to_le_bytes();
    ptr::copy_nonoverlapping(bytes.as_ptr(), dst, 4);
}

#[no_mangle]
pub extern "C" fn aksai_encode(
    in_ptr: i32,
    in_len: i32,
    out_ptr_ptr: i32,
    out_len_ptr: i32,
) -> i32 {
    if in_len < 0 || (in_len as usize) > MAX_FRAME_SIZE {
        return -1;
    }
    let len = in_len as usize;
    let out_len = 4 + len;
    let out_ptr = aksai_alloc(out_len as i32);
    if out_ptr == 0 {
        return -2;
    }

    unsafe {
        let out_dst = out_ptr as *mut u8;
        let len_bytes = (len as u32).to_le_bytes();
        ptr::copy_nonoverlapping(len_bytes.as_ptr(), out_dst, 4);
        if len > 0 {
            let in_src = in_ptr as *const u8;
            ptr::copy_nonoverlapping(in_src, out_dst.add(4), len);
        }
        write_i32_le(out_ptr_ptr, out_ptr);
        write_i32_le(out_len_ptr, out_len as i32);
    }

    0
}

#[no_mangle]
pub extern "C" fn aksai_decode(
    in_ptr: i32,
    in_len: i32,
    out_ptr_ptr: i32,
    out_len_ptr: i32,
    consumed_ptr: i32,
) -> i32 {
    if in_len < 0 {
        return -1;
    }
    let avail = in_len as usize;
    if avail < 4 {
        unsafe {
            write_i32_le(consumed_ptr, 0);
        }
        return 0;
    }

    let in_slice = unsafe { slice::from_raw_parts(in_ptr as *const u8, avail) };
    let payload_len = u32::from_le_bytes([in_slice[0], in_slice[1], in_slice[2], in_slice[3]]) as usize;
    if payload_len > MAX_FRAME_SIZE {
        return -1;
    }

    let total = 4 + payload_len;
    if avail < total {
        unsafe {
            write_i32_le(consumed_ptr, 0);
        }
        return 0;
    }

    let out_ptr = aksai_alloc(payload_len as i32);
    if out_ptr == 0 {
        return -2;
    }

    unsafe {
        if payload_len > 0 {
            ptr::copy_nonoverlapping(in_slice.as_ptr().add(4), out_ptr as *mut u8, payload_len);
        }
        write_i32_le(out_ptr_ptr, out_ptr);
        write_i32_le(out_len_ptr, payload_len as i32);
        write_i32_le(consumed_ptr, total as i32);
    }

    1
}
