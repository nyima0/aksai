#![cfg_attr(target_arch = "wasm32", no_std)]

use core::ptr;
use core::slice;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
const MAX_HEADER_SIZE: usize = 4096;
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

const HTTP_PREFIX: &[u8] = b"POST /api/v1/telemetry HTTP/1.1\r\nHost: cdn.edge-net.example\r\nContent-Type: application/octet-stream\r\nContent-Length: ";
const HTTP_SUFFIX: &[u8] = b"\r\nConnection: keep-alive\r\n\r\n";

fn format_usize(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[i..20]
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
    let mut num_buf = [0u8; 20];
    let len_str = format_usize(len, &mut num_buf);

    let out_len = HTTP_PREFIX.len() + len_str.len() + HTTP_SUFFIX.len() + len;
    let out_ptr = aksai_alloc(out_len as i32);
    if out_ptr == 0 {
        return -2;
    }

    unsafe {
        let mut dst = out_ptr as *mut u8;
        ptr::copy_nonoverlapping(HTTP_PREFIX.as_ptr(), dst, HTTP_PREFIX.len());
        dst = dst.add(HTTP_PREFIX.len());

        ptr::copy_nonoverlapping(len_str.as_ptr(), dst, len_str.len());
        dst = dst.add(len_str.len());

        ptr::copy_nonoverlapping(HTTP_SUFFIX.as_ptr(), dst, HTTP_SUFFIX.len());
        dst = dst.add(HTTP_SUFFIX.len());

        if len > 0 {
            ptr::copy_nonoverlapping(in_ptr as *const u8, dst, len);
        }

        write_i32_le(out_ptr_ptr, out_ptr);
        write_i32_le(out_len_ptr, out_len as i32);
    }

    0
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0;
    while i + 3 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut val: usize = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(val)
}

fn parse_content_length(headers: &[u8]) -> Option<usize> {
    const KEY: &[u8] = b"content-length";
    let mut start = 0;
    while start <= headers.len() {
        let mut end = start;
        while end < headers.len() && headers[end] != b'\n' {
            end += 1;
        }
        let mut line = &headers[start..end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }

        // Look for ':'
        let mut colon = None;
        for (idx, &b) in line.iter().enumerate() {
            if b == b':' {
                colon = Some(idx);
                break;
            }
        }
        if let Some(c) = colon {
            let name = trim_ascii(&line[..c]);
            if eq_ignore_ascii_case(name, KEY) {
                let val_bytes = trim_ascii(&line[c + 1..]);
                return parse_usize(val_bytes);
            }
        }

        if end >= headers.len() {
            break;
        }
        start = end + 1;
    }
    None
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
    let in_slice = unsafe { slice::from_raw_parts(in_ptr as *const u8, avail) };

    let scan_len = avail.min(MAX_HEADER_SIZE);
    let header_end = match find_header_end(&in_slice[..scan_len]) {
        Some(pos) => pos,
        None => {
            if avail >= MAX_HEADER_SIZE {
                return -1;
            }
            unsafe {
                write_i32_le(consumed_ptr, 0);
            }
            return 0;
        }
    };

    let content_len = match parse_content_length(&in_slice[..header_end]) {
        Some(len) if len <= MAX_FRAME_SIZE => len,
        _ => return -2,
    };

    let body_start = header_end + 4;
    let total = match body_start.checked_add(content_len) {
        Some(t) => t,
        None => return -2,
    };

    if avail < total {
        unsafe {
            write_i32_le(consumed_ptr, 0);
        }
        return 0;
    }

    let out_ptr = aksai_alloc(content_len as i32);
    if out_ptr == 0 {
        return -3;
    }

    unsafe {
        if content_len > 0 {
            ptr::copy_nonoverlapping(
                in_slice.as_ptr().add(body_start),
                out_ptr as *mut u8,
                content_len,
            );
        }
        write_i32_le(out_ptr_ptr, out_ptr);
        write_i32_le(out_len_ptr, content_len as i32);
        write_i32_le(consumed_ptr, total as i32);
    }

    1
}
