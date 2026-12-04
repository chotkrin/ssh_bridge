//! Windows Explorer-native IFileOpenDialog. No external GUI process.
#![cfg(windows)]
use crate::common::{err, Result};
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

type HResult = i32;
type ComPtr = *mut c_void;
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
const CLSID: Guid = Guid {
    a: 0xdc1c5a9c,
    b: 0xe88a,
    c: 0x4dde,
    d: [0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7],
};
const IID: Guid = Guid {
    a: 0xd57c7288,
    b: 0xd4ad,
    c: 0x4768,
    d: [0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60],
};
#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, flags: u32) -> HResult;
    fn CoUninitialize();
    fn CoCreateInstance(
        clsid: *const Guid,
        outer: ComPtr,
        context: u32,
        iid: *const Guid,
        object: *mut ComPtr,
    ) -> HResult;
    fn CoTaskMemFree(p: *mut c_void);
}
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}
struct Object(ComPtr);
impl Object {
    unsafe fn method(&self, index: usize) -> *const c_void {
        *(*(self.0 as *const *const *const c_void)).add(index)
    }
    fn new(p: ComPtr) -> Result<Self> {
        if p.is_null() {
            Err(err("COM returned a null pointer"))
        } else {
            Ok(Self(p))
        }
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        unsafe {
            let release: extern "system" fn(ComPtr) -> u32 = std::mem::transmute(self.method(2));
            release(self.0);
        }
    }
}
fn hr(n: HResult, name: &str) -> Result<()> {
    if n < 0 {
        Err(err(format!("{name}: HRESULT 0x{:08X}", n as u32)))
    } else {
        Ok(())
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
unsafe fn path_of(item: &Object) -> Result<PathBuf> {
    // IShellItem::GetDisplayName(SIGDN_FILESYSPATH)
    let get: extern "system" fn(ComPtr, u32, *mut *mut u16) -> HResult =
        std::mem::transmute(item.method(5));
    let mut p: *mut u16 = ptr::null_mut();
    hr(get(item.0, 0x80058000, &mut p), "GetDisplayName")?;
    if p.is_null() {
        return Err(err("empty file path"));
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    let s = OsString::from_wide(std::slice::from_raw_parts(p, n));
    CoTaskMemFree(p.cast());
    Ok(PathBuf::from(s))
}
pub fn pick(title: &str, folders: bool, multi: bool) -> Result<Vec<PathBuf>> {
    unsafe {
        hr(CoInitializeEx(ptr::null_mut(), 2 | 4), "CoInitializeEx")?;
        let _apt = Apartment;
        let mut p = ptr::null_mut();
        hr(
            CoCreateInstance(&CLSID, ptr::null_mut(), 1, &IID, &mut p),
            "Create FileOpenDialog",
        )?;
        let dlg = Object::new(p)?;
        // IFileDialog: SetOptions (9), GetOptions (10), SetTitle (17), Show (3).
        let get: extern "system" fn(ComPtr, *mut u32) -> HResult =
            std::mem::transmute(dlg.method(10));
        let set: extern "system" fn(ComPtr, u32) -> HResult = std::mem::transmute(dlg.method(9));
        let title_fn: extern "system" fn(ComPtr, *const u16) -> HResult =
            std::mem::transmute(dlg.method(17));
        let show: extern "system" fn(ComPtr, ComPtr) -> HResult =
            std::mem::transmute(dlg.method(3));
        let mut flags = 0;
        hr(get(dlg.0, &mut flags), "GetOptions")?;
        // FORCEFILESYSTEM | PATHMUSTEXIST | NOCHANGEDIR | DONTADDTORECENT | NORESOLVELINKS
        flags |= 0x40 | 0x800 | 0x8 | 0x02000000 | 0x00100000;
        if folders {
            flags |= 0x20;
            flags &= !0x1000;
        } else {
            flags |= 0x1000;
            flags &= !0x20;
        }
        if multi {
            flags |= 0x200;
        } else {
            flags &= !0x200;
        }
        hr(set(dlg.0, flags), "SetOptions")?;
        let t = wide(title);
        hr(title_fn(dlg.0, t.as_ptr()), "SetTitle")?;
        let n = show(dlg.0, ptr::null_mut());
        if n as u32 == 0x800704c7 {
            return Ok(Vec::new());
        }
        hr(n, "Show file dialog")?;
        if multi {
            // IFileOpenDialog::GetResults (27); IShellItemArray::GetCount (7), GetItemAt (8).
            let results: extern "system" fn(ComPtr, *mut ComPtr) -> HResult =
                std::mem::transmute(dlg.method(27));
            let mut p = ptr::null_mut();
            hr(results(dlg.0, &mut p), "GetResults")?;
            let arr = Object::new(p)?;
            let count: extern "system" fn(ComPtr, *mut u32) -> HResult =
                std::mem::transmute(arr.method(7));
            let at: extern "system" fn(ComPtr, u32, *mut ComPtr) -> HResult =
                std::mem::transmute(arr.method(8));
            let mut n = 0;
            hr(count(arr.0, &mut n), "GetCount")?;
            if n > 10_000 {
                return Err(err("too many selected files"));
            }
            let mut paths = Vec::new();
            for i in 0..n {
                let mut p = ptr::null_mut();
                hr(at(arr.0, i, &mut p), "GetItemAt")?;
                paths.push(path_of(&Object::new(p)?)?);
            }
            Ok(paths)
        } else {
            let result: extern "system" fn(ComPtr, *mut ComPtr) -> HResult =
                std::mem::transmute(dlg.method(20));
            let mut p = ptr::null_mut();
            hr(result(dlg.0, &mut p), "GetResult")?;
            Ok(vec![path_of(&Object::new(p)?)?])
        }
    }
}
