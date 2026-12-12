use regex::bytes::Regex as BytesRegex;
use regex::Regex as StrRegex;
use std::sync::OnceLock;

/// `cmp byte [rax+8],0; je` before the result store
/// `mov r64,[rsp+disp]; mov [rax+0x60],r64`. Go encodes the stack load with an
/// 8-bit displacement while the slot fits (`48 8b 54 24 78`, App 2.39 and
/// older) and with a 32-bit one once the frame grows (`48 8b 94 24 90 00 00 00`,
/// App 2.40 on Windows, Linux and macOS x64). Only the first six bytes are
/// rewritten, so both forms share the same fix.
pub const MGR_GATE_X64_ORIG_REGEX: &str = r"(?s-u)\x80\x78\x08\x00\x74.\x48\x8b(?:.\x24.|[\x84\x8c\x94\x9c\xa4\xac\xb4\xbc]\x24....)\x48\x89.\x60";
pub const MGR_GATE_X64_PATCHED_REGEX: &str = r"(?s-u)\xc6\x40\x08\x01\x90\x90\x48\x8b(?:.\x24.|[\x84\x8c\x94\x9c\xa4\xac\xb4\xbc]\x24....)\x48\x89.\x60";
pub const MGR_GATE_X64_FIX: &[u8] = b"\xc6\x40\x08\x01\x90\x90";

pub const MGR_GATE_ARM64_ORIG_REGEX: &str =
    r"(?s-u)\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36(?:....){1,2}\x03\x10\x06\xa9";
pub const MGR_GATE_ARM64_PATCHED_REGEX: &str =
    r"(?s-u)\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,2}\x03\x10\x06\xa9";
pub const MGR_GATE_ARM64_FIX: &[u8] = b"\x23\x00\x80\x52\x03\x20\x00\x39";

/// CLI sign-in: CBNZ X1 (error), CBZ X0 (nil result), LDRB W2,[X0,#8],
/// TBNZ W2,#0 (eligible), BL (ineligibility details). The two success
/// branches must share a forward target; the patcher validates all targets.
pub const CLI_GATE_ARM64_ORIG_REGEX: &str = r"(?s-u)[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]";
pub const CLI_GATE_ARM64_PATCHED_REGEX: &str = r"(?s-u)[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]";
/// MOV W2,#1 replaces only the flag load. Preserve nil/error handling and
/// the existing branch, and never write into the authentication result.
pub const CLI_GATE_ARM64_FIX: &[u8] = b"\x22\x00\x80\x52";
pub const CLI_GATE_ARM64_FIX_AT: usize = 8;

/// CLI 1.5.28+ consumer plan gate (`checkConsumerPlanEligibility`):
/// CBNZ X1 (error), CBZ X0 (nil result), LDRB W3,[X0,#8], TBNZ W3,#0 (eligible),
/// two LDRs, BLR X0, TBNZ W0,#0 (skip), LDR, BL (IneligibilityFromResult —
/// validated to share the exact callee address of the login gate).
pub const CLI_GATE_ARM64_PLAN_ORIG_REGEX: &str = r"(?s-u)[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x37........\x00\x00\x3f\xd6[\x00\x20\x40\x60\x80\xa0\xc0\xe0].[\x00-\x07]\x37.......[\x94-\x97]";
pub const CLI_GATE_ARM64_PLAN_PATCHED_REGEX: &str = r"(?s-u)[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x23\x00\x80\x52[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x37........\x00\x00\x3f\xd6[\x00\x20\x40\x60\x80\xa0\xc0\xe0].[\x00-\x07]\x37.......[\x94-\x97]";
/// MOV W3,#1 replaces only the flag load, preserving nil/error checks.
pub const CLI_GATE_ARM64_PLAN_FIX: &[u8] = b"\x23\x00\x80\x52";
pub const CLI_GATE_ARM64_PLAN_FIX_AT: usize = 8;

pub const CLI_GATE_X64_LONG_ORIG_REGEX: &str =
    r"(?s-u)\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00(?:\x0f\x1f\x40\x00)?\x0f\x85....";
/// Keep the null branch and remove only the flag comparison. For non-null
/// pointers the preceding `test %rax, %rax` leaves ZF clear, so `jne` skips
/// the ineligible path without writing to the object.
pub const CLI_GATE_X64_LONG_PATCHED_REGEX: &str =
    r"(?s-u)\x48\x85\xc0\x0f\x84....\x90\x90\x90\x90(?:\x0f\x1f\x40\x00)?\x0f\x85....";
pub const CLI_GATE_X64_LONG_FIX: &[u8] = b"\x90\x90\x90\x90";
pub const CLI_GATE_X64_LONG_FIX_AT: usize = 9;
/// Newer backends keep AuthResult in RCX after checking the error in RAX.
/// Include the error guard and call to IneligibilityFromResult so the RAX
/// comparison inside that diagnostic helper is not mistaken for the login gate.
/// CLI 1.5.28 omits the 1-byte alignment NOP before `call rel32`.
pub const CLI_GATE_X64_BACKEND_ORIG_REGEX: &str = r"(?s-u)\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....\x48\x89\xc8\x90?\xe8....";
pub const CLI_GATE_X64_BACKEND_PATCHED_REGEX: &str = r"(?s-u)\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x90\x90\x90\x90\x0f\x85....\x48\x89\xc8\x90?\xe8....";
/// CLI 1.5.28+ consumer plan gate (`checkConsumerPlanEligibility`): same
/// error/nil/flag guard in RAX/RCX, followed by a callback check and call to
/// `IneligibilityFromResult`. Patched identically with `CLI_GATE_X64_LONG_FIX`.
pub const CLI_GATE_X64_PLAN_ORIG_REGEX: &str = r"(?s-u)\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....\x48\x8b\x94\x24....\x48\x8b\x02\xff\xd0\x90?\x84\xc0\x0f\x85....\x48\x8b\x84\x24....\x90?\xe8....";
pub const CLI_GATE_X64_PLAN_PATCHED_REGEX: &str = r"(?s-u)\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x90\x90\x90\x90\x0f\x85....\x48\x8b\x94\x24....\x48\x8b\x02\xff\xd0\x90?\x84\xc0\x0f\x85....\x48\x8b\x84\x24....\x90?\xe8....";
pub const CLI_GATE_X64_LONG_V1_PATCHED_REGEX: &str =
    r"(?s-u)\x48\x85\xc0\x90\x90\x90\x90\x90\x90\x80\x78\x08\x00(?:\x0f\x1f\x40\x00)?\x0f\x85....";
pub const CLI_GATE_X64_LONG_V1_FIX: &[u8] = b"\x48\x85\xc0\x90\x90\x90\x90\x90\x90";

#[inline]
pub fn regex_mgr_x64_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(MGR_GATE_X64_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_mgr_x64_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(MGR_GATE_X64_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_mgr_arm64_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(MGR_GATE_ARM64_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_mgr_arm64_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(MGR_GATE_ARM64_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_arm64_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_ARM64_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_arm64_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_ARM64_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_arm64_plan_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_ARM64_PLAN_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_arm64_plan_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_ARM64_PLAN_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_long_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_LONG_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_long_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_LONG_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_backend_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_BACKEND_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_backend_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_BACKEND_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_plan_orig() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_PLAN_ORIG_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_plan_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_PLAN_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_cli_x64_long_v1_patched() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CLI_GATE_X64_LONG_V1_PATCHED_REGEX).expect("Valid regex"))
}
#[inline]
pub fn regex_ide_js_patched() -> &'static StrRegex {
    static RE: OnceLock<StrRegex> = OnceLock::new();
    RE.get_or_init(|| {
        StrRegex::new(r"resetIsTierGCPTos\(\)[ \t\r\n]*[,;][ \t\r\n]*true").expect("Valid regex")
    })
}
#[inline]
pub fn regex_ide_main_js_stock() -> &'static StrRegex {
    static RE: OnceLock<StrRegex> = OnceLock::new();
    RE.get_or_init(|| {
        StrRegex::new(
            r#"(resetIsTierGCPTos\(\)[ \t\r\n]*[,;][ \t\r\n]*)(?:this|[A-Za-z_$0-9]+)(?:\.[A-Za-z_$0-9]+)*\.isGoogleInternal"#
        ).expect("Valid regex")
    })
}
