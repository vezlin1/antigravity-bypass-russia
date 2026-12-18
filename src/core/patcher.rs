use crate::core::{
    detector::{FoundTarget, TargetKind},
    opcodes::*,
};
use crate::system::journal;
use object::{Architecture, Object, ObjectSection, SectionKind};
use std::{
    borrow::Cow,
    collections::HashMap,
    fs,
    ops::Range,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::SystemTime,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryState {
    Patched,
    PartiallyPatched,
    Stock,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchOutcome {
    Changed(usize),
    AlreadyPatched,
    Restored,
    AlreadyStock,
    SupersededByUpdate,
    NotApplicable,
}
impl std::fmt::Display for PatchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed(n) => write!(f, "Изменено {n} проверенных участков; backup сохранён"),
            Self::AlreadyPatched => write!(f, "Все поддерживаемые участки уже пропатчены"),
            Self::Restored => write!(f, "Точные исходные байты восстановлены"),
            Self::AlreadyStock => write!(f, "Исходное состояние; изменений нет"),
            Self::SupersededByUpdate => write!(
                f,
                "Файл уже обновлён новой версией приложения; старая запись отката архивирована"
            ),
            Self::NotApplicable => write!(
                f,
                "Поддерживаемых участков патча нет; файл оставлен без изменений"
            ),
        }
    }
}
static OPERATIONS: Mutex<()> = Mutex::new(());
pub fn operation_guard() -> MutexGuard<'static, ()> {
    OPERATIONS.lock().unwrap_or_else(|e| e.into_inner())
}

/// `data` borrows the input until the first byte is changed, so read-only
/// state checks of large executables never allocate a second full copy.
pub(crate) struct Plan<'a> {
    pub data: Cow<'a, [u8]>,
    pub changes: usize,
    pub existing: usize,
    pub profile: String,
}
impl Plan<'_> {
    fn into_owned(self) -> Plan<'static> {
        Plan {
            data: Cow::Owned(self.data.into_owned()),
            changes: self.changes,
            existing: self.existing,
            profile: self.profile,
        }
    }
}

/// Unsupported-version errors name the file digest. Hashing a 100 MB binary is
/// deferred until a caller actually reports the error to the user.
const DIGEST_PLACEHOLDER: &str = "{sha256}";

fn with_digest(error: String, data: &[u8]) -> String {
    if error.contains(DIGEST_PLACEHOLDER) {
        error.replace(DIGEST_PLACEHOLDER, &journal::digest(data))
    } else {
        error
    }
}

pub(crate) fn state_from_counts(stock: usize, patched: usize) -> BinaryState {
    match (stock > 0, patched > 0) {
        (true, true) => BinaryState::PartiallyPatched,
        (true, false) => BinaryState::Stock,
        (false, true) => BinaryState::Patched,
        _ => BinaryState::Unknown,
    }
}
/// `Apply` builds the patched bytes; `Count` only counts stock and patched
/// sites, so a status check never copies a large executable. Both run the same
/// format checks and return the same counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Apply,
    Count,
}

#[cfg(test)]
pub(crate) fn plan_js(data: &[u8]) -> Result<Plan<'_>, String> {
    plan_js_mode(data, Mode::Apply)
}

pub(crate) fn plan_js_mode(data: &[u8], mode: Mode) -> Result<Plan<'_>, String> {
    let text = std::str::from_utf8(data).map_err(|_| "JavaScript не в UTF-8")?;
    let mut output = Cow::Borrowed(data);
    let re = regex_ide_main_js_stock();
    let spans: Vec<_> = re
        .captures_iter(text)
        .map(|c| (c.get(1).unwrap().end(), c.get(0).unwrap().end()))
        .collect();
    let existing = regex_ide_js_patched().find_iter(text).count();
    for (start, end) in spans.iter().filter(|_| mode == Mode::Apply) {
        let output = output.to_mut();
        output[*start..*end].fill(b' ');
        output[*start..*start + 4].copy_from_slice(b"true");
    }
    Ok(Plan {
        data: output,
        changes: spans.len(),
        existing,
        profile: "ide-reset-tier-v1".into(),
    })
}

fn section_range(start: u64, size: u64) -> Result<Range<usize>, String> {
    let start = usize::try_from(start).map_err(|_| "Некорректное смещение секции")?;
    let end = start
        .checked_add(usize::try_from(size).map_err(|_| "Некорректная секция")?)
        .ok_or("Переполнение секции")?;
    Ok(start..end)
}

fn section_bytes<'b>(output: &'b [u8], range: &Range<usize>) -> Result<&'b [u8], String> {
    output
        .get(range.clone())
        .ok_or_else(|| "Секция за пределами файла".into())
}

/// Stock offsets (relative to the section) and the number of patched sites.
type Sites = (Vec<usize>, usize);

fn pair_sites(
    bytes: &[u8],
    original: &regex::bytes::Regex,
    patched: &regex::bytes::Regex,
) -> Sites {
    (
        original.find_iter(bytes).map(|m| m.start()).collect(),
        patched.find_iter(bytes).count(),
    )
}

fn x64_manager_sites(bytes: &[u8]) -> Sites {
    pair_sites(bytes, regex_mgr_x64_orig(), regex_mgr_x64_patched())
}

/// Rewrites the stock sites of one section; the output is copied only when a
/// stock site is actually rewritten.
fn rewrite_sites(
    output: &mut Cow<'_, [u8]>,
    section_range: Range<usize>,
    (offsets, existing): Sites,
    fix: &[u8],
    fix_at: usize,
    max_matches: usize,
    mode: Mode,
) -> Result<(usize, usize), String> {
    if offsets.len() + existing > max_matches {
        return Err("Неоднозначная машинная сигнатура; файл не изменён".into());
    }
    if offsets.is_empty() || mode == Mode::Count {
        return Ok((offsets.len(), existing));
    }
    section_bytes(output, &section_range)?;
    let bytes = &mut output.to_mut()[section_range];
    for offset in &offsets {
        let at = offset
            .checked_add(fix_at)
            .ok_or("Смещение патча переполнено")?;
        let end = at.checked_add(fix.len()).ok_or("Длина патча переполнена")?;
        let slot = bytes
            .get_mut(at..end)
            .ok_or("Патч выходит за пределы секции")?;
        slot.copy_from_slice(fix);
    }
    Ok((offsets.len(), existing))
}

/// Searches the current bytes of the section, then rewrites its stock sites.
#[cfg(test)]
fn apply_pattern(
    output: &mut Cow<'_, [u8]>,
    section_range: Range<usize>,
    original: &regex::bytes::Regex,
    patched: &regex::bytes::Regex,
    fix: &[u8],
    fix_at: usize,
    max_matches: usize,
) -> Result<(usize, usize), String> {
    let sites = pair_sites(section_bytes(output, &section_range)?, original, patched);
    rewrite_sites(
        output,
        section_range,
        sites,
        fix,
        fix_at,
        max_matches,
        Mode::Apply,
    )
}

fn cli_x64_branches_share_target(bytes: &[u8]) -> bool {
    if bytes.len() != 19 && bytes.len() != 23 {
        return false;
    }
    let je = i32::from_le_bytes(bytes[5..9].try_into().unwrap());
    let jne = i32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    9 + i64::from(je) == bytes.len() as i64 + i64::from(jne)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X64GateState {
    Stock,
    Legacy,
    Patched,
}

#[derive(Clone, Copy, Debug)]
struct X64Gate {
    offset: usize,
    len: usize,
    state: X64GateState,
}

type X64Gates = Vec<X64Gate>;

struct X64BackendGates {
    login: X64Gate,
    plan: Option<X64Gate>,
}

/// Inspect all supported variants together. Looking only for stock/v2 misses
/// a v1 gate beside a stock gate and would back up a partially patched file.
fn x64_cli_gates(data: &[u8]) -> Result<Option<X64Gates>, String> {
    let file = object::File::parse(data).map_err(|e| e.to_string())?;
    x64_cli_gates_in(&file, data)
}

fn x64_cli_gates_in(file: &object::File<'_>, data: &[u8]) -> Result<Option<X64Gates>, String> {
    if file.architecture() != Architecture::X86_64 {
        return Ok(None);
    }
    let mut gates = Vec::new();
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((start, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(start, size)?;
        let start = range.start;
        let bytes = section_bytes(data, &range)?;
        // Separate searches: each variant has a long literal prefix for the
        // regex prefilter, which a combined pattern (`test rax, rax` only) lacks.
        for (pattern, state) in [
            (regex_cli_x64_long_orig(), X64GateState::Stock),
            (regex_cli_x64_long_v1_patched(), X64GateState::Legacy),
            (regex_cli_x64_long_patched(), X64GateState::Patched),
        ] {
            for m in pattern.find_iter(bytes) {
                if state != X64GateState::Legacy && !cli_x64_branches_share_target(m.as_bytes()) {
                    return Err("Переходы agy x64 ведут в разные адреса; файл не изменён".into());
                }
                gates.push(X64Gate {
                    offset: start + m.start(),
                    len: m.len(),
                    state,
                });
            }
        }
    }
    gates.sort_unstable_by_key(|gate| gate.offset);
    if !(1..=2).contains(&gates.len())
        || gates
            .windows(2)
            .any(|pair| pair[0].offset + pair[0].len > pair[1].offset)
    {
        return Err(format!(
            "Версия не поддерживается профилем agy-x64-long-v2: совпадений {}. SHA-256 {DIGEST_PLACEHOLDER}",
            gates.len(),
        ));
    }
    Ok(Some(gates))
}

fn validate_x64_backend_match(
    bytes: &[u8],
    start: usize,
    m: regex::bytes::Match<'_>,
    state: X64GateState,
    diagnostic_gates: &[X64Gate],
    check_plan_skip: bool,
) -> Result<X64Gate, String> {
    const ERROR_GUARD_LEN: usize = 9;
    const GATE_LEN: usize = 19;
    const MAX_HELPER_PROLOGUE: usize = 64;
    let code = m.as_bytes();
    let relative = |at| i64::from(i32::from_le_bytes(code[at..at + 4].try_into().unwrap()));
    let error = m.start() as i64 + ERROR_GUARD_LEN as i64 + relative(5);
    let success = m.start() as i64 + 18 + relative(14);
    let helper = m.end() as i64 + relative(code.len() - 4);
    let plan_skip_valid = if check_plan_skip {
        // Tail before `call rel32`: optional `0x90`, then `mov rax,[rsp+disp32]` (8 bytes),
        // preceded immediately by `jne rel32` (skip target).
        let call_nop = usize::from(code[code.len() - 6] == 0x90);
        let skip_end = code.len() - 5 - call_nop - 8;
        let skip = m.start() as i64 + skip_end as i64 + relative(skip_end - 4);
        skip >= m.end() as i64 && skip < bytes.len() as i64
    } else {
        true
    };
    if !cli_x64_branches_share_target(&code[ERROR_GUARD_LEN..ERROR_GUARD_LEN + GATE_LEN])
        || !plan_skip_valid
        || error < m.end() as i64
        || success < m.end() as i64
        || error == success
        || error >= bytes.len() as i64
        || success >= bytes.len() as i64
        || helper < 0
        || diagnostic_gates
            .first()
            .is_some_and(|diag| helper + diag.len as i64 > bytes.len() as i64)
    {
        return Err("Некорректные переходы agy x64 backend; файл не изменён".into());
    }
    let helper_file = start + helper as usize;
    if diagnostic_gates.len() != 1
        || !(helper_file..=helper_file + MAX_HELPER_PROLOGUE).contains(&diagnostic_gates[0].offset)
        || diagnostic_gates[0].offset + diagnostic_gates[0].len > start + bytes.len()
    {
        return Err("Вызов agy x64 backend не ведёт в проверенную диагностическую функцию".into());
    }
    Ok(X64Gate {
        offset: start + m.start() + ERROR_GUARD_LEN,
        len: GATE_LEN,
        state,
    })
}

fn x64_backend_cli_gates_in(
    file: &object::File<'_>,
    data: &[u8],
    diagnostic_gates: &[X64Gate],
) -> Result<Option<X64BackendGates>, String> {
    if file.architecture() != Architecture::X86_64 {
        return Ok(None);
    }
    let mut login = None;
    let mut plan = None;
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((start, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(start, size)?;
        let start = range.start;
        let bytes = section_bytes(data, &range)?;
        for (pattern, state) in [
            (regex_cli_x64_backend_orig(), X64GateState::Stock),
            (regex_cli_x64_backend_patched(), X64GateState::Patched),
        ] {
            for m in pattern.find_iter(bytes) {
                if login.is_some() {
                    return Err(
                        "Неоднозначная проверка входа agy x64 backend; файл не изменён".into(),
                    );
                }
                login = Some(validate_x64_backend_match(
                    bytes,
                    start,
                    m,
                    state,
                    diagnostic_gates,
                    false,
                )?);
            }
        }
        for (pattern, state) in [
            (regex_cli_x64_plan_orig(), X64GateState::Stock),
            (regex_cli_x64_plan_patched(), X64GateState::Patched),
        ] {
            for m in pattern.find_iter(bytes) {
                if plan.is_some() {
                    return Err(
                        "Неоднозначная проверка плана agy x64 backend; файл не изменён".into(),
                    );
                }
                plan = Some(validate_x64_backend_match(
                    bytes,
                    start,
                    m,
                    state,
                    diagnostic_gates,
                    true,
                )?);
            }
        }
    }
    match (login, plan) {
        (Some(login), plan) => Ok(Some(X64BackendGates { login, plan })),
        (None, Some(_)) => {
            Err("Проверка плана agy x64 backend без проверки входа; файл не изменён".into())
        }
        (None, None) => Ok(None),
    }
}

fn plan_x64_cli<'a>(
    file: &object::File<'_>,
    data: &'a [u8],
    legacy_cli: bool,
    diagnostic_gates: X64Gates,
    mode: Mode,
) -> Result<Plan<'a>, String> {
    let backend_gates = if legacy_cli {
        None
    } else {
        x64_backend_cli_gates_in(file, data, &diagnostic_gates)?
    };
    if backend_gates.is_some()
        && diagnostic_gates
            .iter()
            .any(|gate| gate.state != X64GateState::Stock)
    {
        return Err(
            "Обнаружен патч диагностической функции agy x64; необходим проверенный исходный backup"
                .into(),
        );
    }
    let has_backend = backend_gates.is_some();
    let has_plan = backend_gates
        .as_ref()
        .is_some_and(|gates| gates.plan.is_some());
    let gates = match backend_gates {
        Some(backend) => [Some(backend.login), backend.plan]
            .into_iter()
            .flatten()
            .collect(),
        None => diagnostic_gates,
    };
    if gates.iter().any(|gate| {
        if legacy_cli {
            gate.state == X64GateState::Patched
        } else {
            gate.state == X64GateState::Legacy
        }
    }) {
        return Err("Обнаружен старый или смешанный патч agy-x64-long-v1; необходим проверенный исходный backup".into());
    }
    let mut output = Cow::Borrowed(data);
    let mut changes = 0;
    for gate in &gates {
        if gate.state == X64GateState::Stock {
            let (fix, at) = if legacy_cli {
                (CLI_GATE_X64_LONG_V1_FIX, 0)
            } else {
                (CLI_GATE_X64_LONG_FIX, CLI_GATE_X64_LONG_FIX_AT)
            };
            // The gate edit cannot create or remove a manager-gate match (their
            // fixed bytes never overlap), so counting can skip it.
            if mode == Mode::Apply {
                output.to_mut()[gate.offset + at..gate.offset + at + fix.len()]
                    .copy_from_slice(fix);
            }
            changes += 1;
        }
    }
    let mut existing = gates.len() - changes;
    let mut hub_sites = 0;
    // New IDEs run agy --hub, which also uses PersonalAuthValidator.Validate.
    // Older CLI builds may lack this gate. Keep the legacy planner byte-exact
    // for backup migration, and include all gates in the current transaction.
    if !legacy_cli {
        for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
            let Some((start, size)) = section.file_range() else {
                continue;
            };
            let range = section_range(start, size)?;
            let sites = x64_manager_sites(section_bytes(&output, &range)?);
            let (stock, patched) =
                rewrite_sites(&mut output, range, sites, MGR_GATE_X64_FIX, 0, 1, mode)?;
            hub_sites += stock + patched;
            changes += stock;
            existing += patched;
        }
        if hub_sites > 1 {
            return Err("Неоднозначная проверка авторизации agy --hub; файл не изменён".into());
        }
    }
    Ok(Plan {
        data: output,
        changes,
        existing,
        profile: if legacy_cli {
            "agy-x64-long-v1"
        } else if has_plan {
            "agy-x64-backend-v5"
        } else if has_backend {
            "agy-x64-backend-v4"
        } else if hub_sites > 0 {
            "agy-x64-cli-hub-v3"
        } else {
            "agy-x64-long-v2"
        }
        .into(),
    })
}

fn arm64_branch_target(instruction: u32, pc: usize, bits: u32, shift: u32) -> i64 {
    let immediate = (instruction >> shift) & ((1 << bits) - 1);
    let signed = ((immediate as i32) << (32 - bits)) >> (32 - bits);
    pc as i64 + i64::from(signed) * 4
}

fn cli_arm64_login_details_target(bytes: &[u8], offset: usize, section_size: usize) -> Option<i64> {
    if bytes.len() != 20 || !offset.is_multiple_of(4) {
        return None;
    }
    let instruction = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let error = arm64_branch_target(instruction(0), offset, 19, 5);
    let nil = arm64_branch_target(instruction(4), offset + 4, 19, 5);
    let eligible = arm64_branch_target(instruction(12), offset + 12, 14, 5);
    let details = arm64_branch_target(instruction(16), offset + 16, 26, 0);
    let inside = |target: i64| target >= 0 && target < section_size as i64;
    let valid = nil == eligible
        && nil >= (offset + bytes.len()) as i64
        && error >= (offset + bytes.len()) as i64
        && error != nil
        && inside(nil)
        && inside(error)
        && inside(details);
    valid.then_some(details)
}

fn cli_arm64_plan_details_target(bytes: &[u8], offset: usize, section_size: usize) -> Option<i64> {
    if bytes.len() != 40 || !offset.is_multiple_of(4) {
        return None;
    }
    let instruction = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let error = arm64_branch_target(instruction(0), offset, 19, 5);
    let nil = arm64_branch_target(instruction(4), offset + 4, 19, 5);
    let eligible = arm64_branch_target(instruction(12), offset + 12, 14, 5);
    let skip = arm64_branch_target(instruction(28), offset + 28, 14, 5);
    let details = arm64_branch_target(instruction(36), offset + 36, 26, 0);
    let inside = |target: i64| target >= 0 && target < section_size as i64;
    let valid = nil == eligible
        && nil >= (offset + bytes.len()) as i64
        && error >= (offset + bytes.len()) as i64
        && skip >= (offset + bytes.len()) as i64
        && error != nil
        && inside(nil)
        && inside(error)
        && inside(skip)
        && inside(details);
    valid.then_some(details)
}

/// Whether the sign-in or plan gate matches could differ after the core edits
/// at `core_offsets`. Only matches that overlap an edit can change; those
/// cases are counted from patched bytes.
#[cfg(test)]
fn core_edit_touches_login(bytes: &[u8], core_offsets: &[usize], login_found: &[usize]) -> bool {
    core_edit_touches_arm64_gates(bytes, core_offsets, login_found, &[], MGR_GATE_ARM64_FIX)
}

fn core_edit_touches_arm64_gates(
    bytes: &[u8],
    core_offsets: &[usize],
    login_found: &[usize],
    plan_found: &[usize],
    fix: &[u8],
) -> bool {
    const LOGIN_LEN: usize = 20;
    const PLAN_LEN: usize = 40;
    core_offsets.iter().any(|&edit| {
        let edit_end = edit + fix.len();
        if login_found
            .iter()
            .any(|&login| login < edit_end && edit < login + LOGIN_LEN)
            || plan_found
                .iter()
                .any(|&plan| plan < edit_end && edit < plan + PLAN_LEN)
        {
            return true;
        }
        let max_len = PLAN_LEN;
        let start = edit.saturating_sub(max_len - 1);
        let end = (edit_end + max_len - 1).min(bytes.len());
        let Some(window) = bytes.get(start..end) else {
            return true;
        };
        let mut window = window.to_vec();
        let at = edit - start;
        if window.len() < at + fix.len() {
            return true;
        }
        window[at..at + fix.len()].copy_from_slice(fix);
        regex_cli_arm64_orig().is_match(&window)
            || regex_cli_arm64_patched().is_match(&window)
            || regex_cli_arm64_plan_orig().is_match(&window)
            || regex_cli_arm64_plan_patched().is_match(&window)
    })
}

fn plan_arm64_cli<'a>(
    file: &object::File<'_>,
    data: &'a [u8],
    mode: Mode,
) -> Result<Plan<'a>, String> {
    let mut output = Cow::Borrowed(data);
    let (mut core_stock, mut core_patched) = (0, 0);
    let (mut login_stock, mut login_patched) = (0, 0);
    let (mut plan_stock, mut plan_patched) = (0, 0);
    let mut login_details_addr: Option<i64> = None;
    let mut plan_details_addr: Option<i64> = None;
    let core_v2 = arm64_cli_core_v2_gate(file, data)?;
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(offset, size)?;
        let bytes = section_bytes(&output, &range)?;
        let login_stock_found: Vec<_> = regex_cli_arm64_orig().find_iter(bytes).collect();
        let login_patched_found: Vec<_> = regex_cli_arm64_patched().find_iter(bytes).collect();
        let plan_stock_found: Vec<_> = regex_cli_arm64_plan_orig().find_iter(bytes).collect();
        let plan_patched_found: Vec<_> = regex_cli_arm64_plan_patched().find_iter(bytes).collect();
        let core_stock_found: Vec<_> = regex_mgr_arm64_orig().find_iter(bytes).collect();
        let core_patched_found: Vec<_> = regex_mgr_arm64_patched().find_iter(bytes).collect();
        if !section.address().is_multiple_of(4)
            || core_stock_found
                .iter()
                .chain(&core_patched_found)
                .any(|m| !m.start().is_multiple_of(4))
        {
            return Err("Некорректные переходы или выравнивание agy ARM64; файл не изменён".into());
        }
        let sec_addr = i64::try_from(section.address()).map_err(|_| "Некорректный адрес секции")?;
        for m in login_stock_found.iter().chain(&login_patched_found) {
            let Some(details) =
                cli_arm64_login_details_target(m.as_bytes(), m.start(), bytes.len())
            else {
                return Err(
                    "Некорректные переходы или выравнивание agy ARM64; файл не изменён".into(),
                );
            };
            login_details_addr = Some(sec_addr + details);
        }
        for m in plan_stock_found.iter().chain(&plan_patched_found) {
            let Some(details) = cli_arm64_plan_details_target(m.as_bytes(), m.start(), bytes.len())
            else {
                return Err(
                    "Некорректные переходы или выравнивание agy ARM64; файл не изменён".into(),
                );
            };
            plan_details_addr = Some(sec_addr + details);
        }
        let starts = |found: &[regex::bytes::Match<'_>]| -> Vec<usize> {
            found.iter().map(|m| m.start()).collect()
        };
        let mut core_offsets = starts(&core_stock_found);
        let mut core_existing = core_patched_found.len();
        let mut core_fix: &[u8] = MGR_GATE_ARM64_FIX;
        // v1 found nothing anywhere: use the shape-matched gate of this section.
        if let Some(gate) = core_v2.as_ref().filter(|gate| range.contains(&gate.offset)) {
            if gate.patched {
                core_existing += 1;
            } else {
                core_offsets.push(gate.offset - range.start);
            }
            core_fix = &gate.fix;
        }
        if mode == Mode::Count {
            let login_found: Vec<usize> = starts(&login_stock_found)
                .into_iter()
                .chain(starts(&login_patched_found))
                .collect();
            let plan_found: Vec<usize> = starts(&plan_stock_found)
                .into_iter()
                .chain(starts(&plan_patched_found))
                .collect();
            if core_edit_touches_arm64_gates(
                bytes,
                &core_offsets,
                &login_found,
                &plan_found,
                core_fix,
            ) {
                // Rare overlap: count from the patched bytes, as patching does.
                return plan_arm64_cli(file, data, Mode::Apply);
            }
        }
        let core_sites = (core_offsets, core_existing);
        let login_sites: Sites = (starts(&login_stock_found), login_patched_found.len());
        let plan_sites: Sites = (starts(&plan_stock_found), plan_patched_found.len());
        let (stock, patched) =
            rewrite_sites(&mut output, range.clone(), core_sites, core_fix, 0, 1, mode)?;
        core_stock += stock;
        core_patched += patched;
        // Re-search sign-in and plan gates in the bytes after a core edit.
        let login_sites = if stock > 0 && mode == Mode::Apply {
            pair_sites(
                section_bytes(&output, &range)?,
                regex_cli_arm64_orig(),
                regex_cli_arm64_patched(),
            )
        } else {
            login_sites
        };
        let (l_stock, l_patched) = rewrite_sites(
            &mut output,
            range.clone(),
            login_sites,
            CLI_GATE_ARM64_FIX,
            CLI_GATE_ARM64_FIX_AT,
            1,
            mode,
        )?;
        login_stock += l_stock;
        login_patched += l_patched;
        let plan_sites = if (stock > 0 || l_stock > 0) && mode == Mode::Apply {
            pair_sites(
                section_bytes(&output, &range)?,
                regex_cli_arm64_plan_orig(),
                regex_cli_arm64_plan_patched(),
            )
        } else {
            plan_sites
        };
        let (p_stock, p_patched) = rewrite_sites(
            &mut output,
            range,
            plan_sites,
            CLI_GATE_ARM64_PLAN_FIX,
            CLI_GATE_ARM64_PLAN_FIX_AT,
            1,
            mode,
        )?;
        plan_stock += p_stock;
        plan_patched += p_patched;
    }
    let plan_total = plan_stock + plan_patched;
    if plan_total > 1 {
        return Err("Неоднозначная проверка плана agy ARM64; файл не изменён".into());
    }
    // A v1 core-only patch is partial. Never report full success when the
    // independent sign-in gate is absent or ambiguous in a future executable.
    if core_stock + core_patched != 1 || login_stock + login_patched != 1 {
        return Err(format!(
            "Версия не поддерживается профилем agy-arm64-v2: core {}, login {}. SHA-256 {DIGEST_PLACEHOLDER}",
            core_stock + core_patched,
            login_stock + login_patched,
        ));
    }
    if plan_total == 1 && plan_details_addr != login_details_addr {
        return Err(
            "Вызов проверки плана agy ARM64 не совпадает с диагностической функцией входа; файл не изменён"
                .into(),
        );
    }
    Ok(Plan {
        data: output,
        changes: core_stock + login_stock + plan_stock,
        existing: core_patched + login_patched + plan_patched,
        profile: if core_v2.is_some() {
            "agy-arm64-v4"
        } else if plan_total == 1 {
            "agy-arm64-v3"
        } else {
            "agy-arm64-v2"
        }
        .into(),
    })
}

fn plan_binary(data: &[u8], kind: TargetKind) -> Result<Plan<'_>, String> {
    plan_binary_with_cli_profile(data, kind, false)
}

fn arm64_manager_sites(bytes: &[u8]) -> Sites {
    pair_sites(bytes, regex_mgr_arm64_orig(), regex_mgr_arm64_patched())
}

/// One stock or already patched site of the ARM64 personal-auth gate.
struct Arm64CoreGate {
    offset: usize,
    patched: bool,
    fix: [u8; 8],
}

/// Decodes the `LDRB Wt, [Xb, #8]` that loads the eligibility flag.
fn arm64_ldrb_flag(word: u32) -> Option<(u32, u32)> {
    ((word & 0xFFC0_0000) == 0x3940_0000 && ((word >> 10) & 0xFFF) == 8)
        .then(|| (word & 0x1F, (word >> 5) & 0x1F))
}

/// Decodes `STRB Wt, [Xb, #8]`, the second instruction of the patched gate.
fn arm64_strb_flag(word: u32, flag: u32) -> Option<u32> {
    ((word & 0xFFC0_0000) == 0x3900_0000 && ((word >> 10) & 0xFFF) == 8 && (word & 0x1F) == flag)
        .then(|| (word >> 5) & 0x1F)
}

/// Decodes `MOV Wt, #1`, the first instruction of the patched gate.
fn arm64_mov_one(word: u32) -> Option<u32> {
    ((word & 0xFFE0_0000) == 0x5280_0000 && ((word >> 5) & 0xFFFF) == 1).then(|| word & 0x1F)
}

/// Decodes `TBZ Wt, #0, #imm` and returns the byte delta from the instruction.
/// The mask covers `b5:b40`, so only a test of bit 0 (the flag) is accepted.
fn arm64_tbz_flag(word: u32, flag: u32) -> Option<i32> {
    if (word & 0xFFF8_0000) != 0x3600_0000 || (word & 0x1F) != flag {
        return None;
    }
    let mut imm = ((word >> 5) & 0x3FFF) as i32;
    if imm & 0x2000 != 0 {
        imm -= 0x4000;
    }
    Some(imm * 4)
}

/// Decodes `LDP Xa, Xb, [SP, #imm]`.
fn arm64_ldp_sp(word: u32) -> Option<(u32, u32)> {
    ((word & 0xFFC0_0000) == 0xA940_0000 && ((word >> 5) & 0x1F) == 31)
        .then(|| (word & 0x1F, (word >> 10) & 0x1F))
}

/// Decodes `STP Xa, Xb, [Xp, #0x60]`, the result write of the success path.
fn arm64_stp_result(word: u32, pointer: u32) -> Option<(u32, u32)> {
    ((word & 0xFFC0_0000) == 0xA900_0000
        && ((word >> 5) & 0x1F) == pointer
        && ((word >> 15) & 0x7F) == 12)
        .then(|| (word & 0x1F, (word >> 10) & 0x1F))
}

/// `MOV Wflag, #1; STRB Wflag, [Xpointer, #8]` for the decoded registers.
fn arm64_flag_fix(flag: u32, pointer: u32) -> [u8; 8] {
    let mov = 0x5280_0000 | (1 << 5) | flag;
    let strb = 0x3900_2000 | (pointer << 5) | flag;
    let mut fix = [0u8; 8];
    fix[..4].copy_from_slice(&mov.to_le_bytes());
    fix[4..].copy_from_slice(&strb.to_le_bytes());
    fix
}

/// Finds the language-server gate (`if err == nil && gate.flag&1 != 0`) by
/// validating the relations between its four instructions instead of fixed
/// registers and stack slots:
/// `LDRB Wt,[Xb,#8]; TBZ Wt,#0,<past the write>; LDP Xa,Xc,[SP,#imm];
/// STP Xa,Xc,[Xb,#0x60]`. The 2.40 build moved the flag from W3/X0 to W4/X3
/// without changing the surrounding result write, so the byte-locked v1
/// signature no longer matches.
fn arm64_core_gates(bytes: &[u8], base: usize) -> Vec<Arm64CoreGate> {
    let mut gates = Vec::new();
    if bytes.len() < 16 {
        return gates;
    }
    let words = bytes.len() / 4;
    for index in 0..words.saturating_sub(3) {
        let at = index * 4;
        let word = |k: usize| {
            let start = at + k * 4;
            u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap())
        };
        let (w0, w1, w2, w3) = (word(0), word(1), word(2), word(3));
        let address = base + at;
        if let Some((flag, pointer)) = arm64_ldrb_flag(w0) {
            let target = arm64_tbz_flag(w1, flag).map(|delta| 4 + delta);
            // The branch must skip the whole result write (16 bytes) but stay
            // inside the same function.
            if matches!(target, Some(ahead) if ahead > 16 && ahead <= 0x400) {
                if let (Some(pair), Some(stored)) =
                    (arm64_ldp_sp(w2), arm64_stp_result(w3, pointer))
                {
                    if pair == stored {
                        gates.push(Arm64CoreGate {
                            offset: address,
                            patched: false,
                            fix: arm64_flag_fix(flag, pointer),
                        });
                        continue;
                    }
                }
            }
        }
        if let Some(flag) = arm64_mov_one(w0) {
            if let Some(pointer) = arm64_strb_flag(w1, flag) {
                if let (Some(pair), Some(stored)) =
                    (arm64_ldp_sp(w2), arm64_stp_result(w3, pointer))
                {
                    if pair == stored {
                        gates.push(Arm64CoreGate {
                            offset: address,
                            patched: true,
                            fix: arm64_flag_fix(flag, pointer),
                        });
                    }
                }
            }
        }
    }
    gates
}

/// Stock and patched shape-matched core gates in all executable sections,
/// with absolute file offsets.
fn arm64_core_v2_gates(file: &object::File<'_>, data: &[u8]) -> Result<Vec<Arm64CoreGate>, String> {
    let mut gates = Vec::new();
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(offset, size)?;
        gates.extend(arm64_core_gates(section_bytes(data, &range)?, range.start));
    }
    Ok(gates)
}

/// The ARM64 CLI core gate located by instruction shape, used only when no
/// byte-locked v1 site exists in any executable section. CLI 1.5.30 (built
/// with App 2.40) moved the flag from W3/X0 to W4/X3 exactly as the 2.40
/// language server did.
fn arm64_cli_core_v2_gate(
    file: &object::File<'_>,
    data: &[u8],
) -> Result<Option<Arm64CoreGate>, String> {
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        let bytes = section_bytes(data, &section_range(offset, size)?)?;
        if regex_mgr_arm64_orig().is_match(bytes) || regex_mgr_arm64_patched().is_match(bytes) {
            return Ok(None);
        }
    }
    let mut gates = arm64_core_v2_gates(file, data)?;
    if gates.len() > 1 {
        return Err("Неоднозначная проверка авторизации agy ARM64; файл не изменён".into());
    }
    Ok(gates.pop())
}

/// Patches the language server's personal-auth gate. The byte-locked v1
/// profile runs first; if it finds nothing, the same gate is located through
/// its instruction relations and patched with the equivalent register pair.
fn plan_arm64_language_server<'a>(
    file: &object::File<'_>,
    data: &'a [u8],
    mode: Mode,
) -> Result<Plan<'a>, String> {
    let mut output = Cow::Borrowed(data);
    let (mut changes, mut existing) = (0, 0);
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(offset, size)?;
        let found = arm64_manager_sites(section_bytes(&output, &range)?);
        let (c, p) = rewrite_sites(&mut output, range, found, MGR_GATE_ARM64_FIX, 0, 1, mode)?;
        changes += c;
        existing += p;
    }
    if changes + existing > 0 {
        return Ok(Plan {
            data: output,
            changes,
            existing,
            profile: "core-arm64-v1".into(),
        });
    }
    let gates = arm64_core_v2_gates(file, &output)?;
    let gate = match gates.as_slice() {
        [] => {
            return Err(format!(
                "Версия не поддерживается профилем core-arm64-v2: совпадений 0. SHA-256 {DIGEST_PLACEHOLDER}"
            ))
        }
        [gate] => gate,
        _ => {
            return Err(
                "Неоднозначная проверка авторизации language_server ARM64; файл не изменён".into(),
            )
        }
    };
    if !gate.patched && mode == Mode::Apply {
        output.to_mut()[gate.offset..gate.offset + gate.fix.len()].copy_from_slice(&gate.fix);
    }
    Ok(Plan {
        data: output,
        changes: usize::from(!gate.patched),
        existing: usize::from(gate.patched),
        profile: "core-arm64-v2".into(),
    })
}

fn plan_binary_with_cli_profile(
    data: &[u8],
    kind: TargetKind,
    legacy_cli: bool,
) -> Result<Plan<'_>, String> {
    plan_binary_mode(data, kind, legacy_cli, Mode::Apply)
}

fn plan_binary_mode(
    data: &[u8],
    kind: TargetKind,
    legacy_cli: bool,
    mode: Mode,
) -> Result<Plan<'_>, String> {
    let file = object::File::parse(data)
        .map_err(|e| format!("Неподдерживаемый executable (PE/ELF/Mach-O): {e}"))?;
    if kind == TargetKind::AgyCli && file.architecture() == Architecture::Aarch64 && !legacy_cli {
        return plan_arm64_cli(&file, data, mode);
    }
    if kind == TargetKind::AgyCli && file.architecture() == Architecture::X86_64 {
        let gates = x64_cli_gates_in(&file, data)?.ok_or("Нет профиля agy x64")?;
        return plan_x64_cli(&file, data, legacy_cli, gates, mode);
    }
    if kind == TargetKind::LanguageServer && file.architecture() == Architecture::Aarch64 {
        return plan_arm64_language_server(&file, data, mode);
    }
    let (sites, fix, fix_at, max_matches, profile): (fn(&[u8]) -> Sites, _, _, _, _) =
        match (kind, file.architecture()) {
            (TargetKind::LanguageServer, Architecture::X86_64) => {
                (x64_manager_sites, MGR_GATE_X64_FIX, 0, 1, "core-x64-v1")
            }
            (TargetKind::AgyCli, Architecture::Aarch64) => (
                arm64_manager_sites,
                MGR_GATE_ARM64_FIX,
                0,
                1,
                "agy-arm64-v1",
            ),
            _ => return Err("Нет профиля патча для этой архитектуры/компонента".into()),
        };
    let mut output = Cow::Borrowed(data);
    let (mut changes, mut existing) = (0, 0);
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        let range = section_range(offset, size)?;
        let found = sites(section_bytes(&output, &range)?);
        let (c, p) = rewrite_sites(&mut output, range, found, fix, fix_at, max_matches, mode)?;
        changes += c;
        existing += p;
    }
    let total = changes + existing;
    if total == 0 || total > max_matches {
        return Err(format!(
            "Версия не поддерживается профилем {profile}: совпадений {}. SHA-256 {DIGEST_PLACEHOLDER}",
            changes + existing,
        ));
    }
    Ok(Plan {
        data: output,
        changes,
        existing,
        profile: profile.into(),
    })
}

/// A legacy v1 or diagnostic-only x64 CLI patch needs its verified backup;
/// anything else gets a plan. The x64 gates are parsed and searched once.
enum Scan<'a> {
    LegacyX64V1,
    LegacyX64Diagnostic,
    Plan(Result<Plan<'a>, String>),
}

fn scan(data: &[u8], kind: TargetKind, mode: Mode) -> Scan<'_> {
    if kind == TargetKind::AgyCli {
        if let Ok(file) = object::File::parse(data) {
            if file.architecture() == Architecture::X86_64 {
                return match x64_cli_gates_in(&file, data) {
                    Ok(Some(gates))
                        if gates.iter().any(|gate| gate.state == X64GateState::Legacy) =>
                    {
                        Scan::LegacyX64V1
                    }
                    Ok(Some(gates))
                        if gates.iter().any(|gate| gate.state == X64GateState::Patched)
                            && x64_backend_cli_gates_in(&file, data, &gates)
                                .is_ok_and(|gates| gates.is_some()) =>
                    {
                        Scan::LegacyX64Diagnostic
                    }
                    Ok(Some(gates)) => Scan::Plan(plan_x64_cli(&file, data, false, gates, mode)),
                    Ok(None) => Scan::Plan(plan_mode(data, kind, mode)),
                    Err(error) => Scan::Plan(Err(error)),
                };
            }
        }
    }
    Scan::Plan(plan_mode(data, kind, mode))
}

// Select the App profile using its package metadata and exclude IDE archives.
fn uses_app_plan_profile(target: &FoundTarget) -> bool {
    if target.kind != TargetKind::LanguageServer {
        return false;
    }
    let Some(bin) = target.path.parent() else {
        return false;
    };
    if !bin
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("bin"))
    {
        return false;
    }
    let Some(resources) = bin.parent() else {
        return false;
    };
    let asar = resources.join("app.asar");
    if crate::core::asar::has_ide_entry(&asar) != Some(false) {
        return false;
    }
    let Some(version) = crate::core::asar::read_asar_package_version(&asar) else {
        return false;
    };
    let mut parts = version.split('.');
    match (
        parts.next().and_then(|v| v.parse::<u32>().ok()),
        parts.next().and_then(|v| v.parse::<u32>().ok()),
    ) {
        (Some(major), Some(minor)) => (major, minor) >= (2, 41),
        _ => false,
    }
}

fn plan_app_fields(data: &[u8], mode: Mode) -> Result<Plan<'_>, String> {
    let file =
        object::File::parse(data).map_err(|e| format!("Неподдерживаемый executable: {e}"))?;
    if !matches!(
        file.architecture(),
        Architecture::X86_64 | Architecture::Aarch64
    ) {
        return Err("Архитектура не поддерживается".into());
    }
    const ORIGINAL: &[u8] = b"ineligible";
    const REPLACEMENT: &[u8] = b"inexigible";
    let positions: Vec<_> = memchr::memmem::find_iter(data, ORIGINAL).collect();
    let existing = memchr::memmem::find_iter(data, REPLACEMENT).count();
    if positions.is_empty() && existing == 0 {
        return Err("Версия/сигнатура не поддерживается; файл не изменён".into());
    }
    let mut output = Cow::Borrowed(data);
    if matches!(mode, Mode::Apply) && !positions.is_empty() {
        let bytes = output.to_mut();
        for &offset in &positions {
            bytes[offset..offset + ORIGINAL.len()].copy_from_slice(REPLACEMENT);
        }
    }
    Ok(Plan {
        data: output,
        changes: positions.len(),
        existing,
        profile: "app-plan-fields-v1".into(),
    })
}

fn scan_target<'a>(data: &'a [u8], target: &FoundTarget, mode: Mode) -> Scan<'a> {
    if uses_app_plan_profile(target) {
        Scan::Plan(plan_app_fields(data, mode))
    } else {
        scan(data, target.kind, mode)
    }
}

fn plan(data: &[u8], kind: TargetKind) -> Result<Plan<'_>, String> {
    plan_mode(data, kind, Mode::Apply)
}

fn plan_mode(data: &[u8], kind: TargetKind, mode: Mode) -> Result<Plan<'_>, String> {
    match kind {
        TargetKind::IdeMainJs => plan_js_mode(data, mode),
        TargetKind::IdeAsar => crate::core::asar::plan_asar_mode(data, mode),
        _ => plan_binary_mode(data, kind, false, mode),
    }
}
/// File identity used to reuse a state result across dashboard redraws. Any
/// update replaces the file (new mtime/size); patch/restore also clear it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: SystemTime,
}

type StateCache = HashMap<(PathBuf, TargetKind), (FileStamp, BinaryState)>;
static STATES: Mutex<Option<StateCache>> = Mutex::new(None);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok()?,
    })
}

fn forget_cached_states() {
    if let Ok(mut cache) = STATES.lock() {
        *cache = None;
    }
}

pub fn check_target_state(target: &FoundTarget) -> BinaryState {
    let key = (target.path.clone(), target.kind);
    let before = file_stamp(&target.path);
    if let (Some(stamp), Ok(cache)) = (before, STATES.lock()) {
        if let Some((cached, state)) = cache.as_ref().and_then(|c| c.get(&key)) {
            if *cached == stamp {
                return *state;
            }
        }
    }
    // A read error (for example a file briefly locked by the IDE or an
    // updater) is reported as Unknown but never cached: the next refresh
    // reads the unchanged file again.
    let Ok(data) = fs::read(&target.path) else {
        return BinaryState::Unknown;
    };
    let state = state_for_scan(scan_target(&data, target, Mode::Count));
    // A file replaced during the scan is not cached under either stamp.
    if let Some(stamp) = before.filter(|stamp| file_stamp(&target.path) == Some(*stamp)) {
        if let Ok(mut cache) = STATES.lock() {
            let cache = cache.get_or_insert_with(HashMap::new);
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(key, (stamp, state));
        }
    }
    state
}

fn state_for_data(data: &[u8], kind: TargetKind) -> BinaryState {
    // Status needs only the counts: never build (and copy) patched bytes.
    state_for_scan(scan(data, kind, Mode::Count))
}

fn state_for_scan(scan: Scan<'_>) -> BinaryState {
    match scan {
        Scan::LegacyX64V1 | Scan::LegacyX64Diagnostic => BinaryState::PartiallyPatched,
        Scan::Plan(Ok(p)) => state_from_counts(p.changes, p.existing),
        Scan::Plan(Err(_)) => BinaryState::Unknown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchCounts {
    pub matches: Option<usize>,
    pub core: Option<usize>,
    pub login: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInspection {
    pub state: BinaryState,
    pub profile: Option<&'static str>,
    pub reason: Option<&'static str>,
    pub counts: Option<MatchCounts>,
    pub has_reset_tier_anchor: Option<bool>,
    pub has_google_internal_anchor: Option<bool>,
}

fn js_anchor_flags(data: &[u8], kind: TargetKind) -> (Option<bool>, Option<bool>) {
    if kind != TargetKind::IdeMainJs {
        return (None, None);
    }
    match std::str::from_utf8(data) {
        Ok(text) => (
            Some(text.contains("resetIsTierGCPTos")),
            Some(text.contains("isGoogleInternal")),
        ),
        Err(_) => (None, None),
    }
}

fn known_profile(name: &str) -> Option<&'static str> {
    match name {
        "core-x64-v1" => Some("core-x64-v1"),
        "app-plan-fields-v1" => Some("app-plan-fields-v1"),
        "core-arm64-v1" => Some("core-arm64-v1"),
        "core-arm64-v2" => Some("core-arm64-v2"),
        "agy-arm64-v1" => Some("agy-arm64-v1"),
        "agy-arm64-v2" => Some("agy-arm64-v2"),
        "agy-arm64-v3" => Some("agy-arm64-v3"),
        "agy-arm64-v4" => Some("agy-arm64-v4"),
        "agy-x64-long-v1" => Some("agy-x64-long-v1"),
        "agy-x64-long-v2" => Some("agy-x64-long-v2"),
        "agy-x64-cli-hub-v3" => Some("agy-x64-cli-hub-v3"),
        "agy-x64-backend-v4" => Some("agy-x64-backend-v4"),
        "agy-x64-backend-v5" => Some("agy-x64-backend-v5"),
        "ide-reset-tier-v1" => Some("ide-reset-tier-v1"),
        "asar-ide-reset-tier-v1" => Some("asar-ide-reset-tier-v1"),
        _ => None,
    }
}

fn parse_leading_usize(text: &str) -> Option<usize> {
    let digits: String = text
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn classify_scan_error(error: &str) -> (Option<&'static str>, &'static str, Option<MatchCounts>) {
    if let Some(rest) = error.strip_prefix("Версия не поддерживается профилем ")
    {
        let (profile_str, detail) = rest.split_once(':').unwrap_or((rest, ""));
        let profile = known_profile(profile_str.trim());
        let counts = if let Some(after_core) = detail.trim().strip_prefix("core ") {
            let core = parse_leading_usize(after_core);
            let login = after_core
                .split_once("login ")
                .and_then(|(_, right)| parse_leading_usize(right));
            Some(MatchCounts {
                matches: None,
                core,
                login,
            })
        } else {
            detail
                .trim()
                .strip_prefix("совпадений ")
                .map(|after_matches| MatchCounts {
                    matches: parse_leading_usize(after_matches),
                    core: None,
                    login: None,
                })
        };
        return (profile, "profile_mismatch", counts);
    }
    if error.starts_with("Неподдерживаемый executable") {
        (None, "unsupported_executable", None)
    } else if error.starts_with("Нет профиля") {
        (None, "unsupported_architecture", None)
    } else if error.starts_with("Неоднозначная") {
        (None, "ambiguous_signature", None)
    } else if error.contains("переходы")
        || error.contains("Переходы")
        || error.contains("не ведёт в проверенную")
    {
        (None, "invalid_branches", None)
    } else if error.contains("agy-x64-long-v1") {
        (Some("agy-x64-long-v1"), "legacy_x64_v1", None)
    } else if error.contains("диагностической функции") {
        (Some("agy-x64-backend-v4"), "legacy_x64_diagnostic", None)
    } else if error.contains("integrity") {
        (Some("asar-ide-reset-tier-v1"), "asar_integrity", None)
    } else if error.contains("ASAR") {
        (Some("asar-ide-reset-tier-v1"), "asar_invalid", None)
    } else if error.contains("UTF-8") {
        (Some("ide-reset-tier-v1"), "invalid_utf8", None)
    } else if error.contains("секц") || error.contains("Секц") {
        (None, "invalid_section", None)
    } else {
        (None, "scan_error", None)
    }
}

/// Structured, allowlisted inspection for support reports: explains why a file
/// is `Unknown` or `PartiallyPatched` without exporting raw error strings.
pub fn inspect_target(target: &FoundTarget) -> TargetInspection {
    let data = match fs::read(&target.path) {
        Ok(data) => data,
        Err(error) => {
            let reason = match error.kind() {
                std::io::ErrorKind::NotFound => "not_found",
                std::io::ErrorKind::PermissionDenied => "permission_denied",
                _ => "read_failed",
            };
            return TargetInspection {
                state: BinaryState::Unknown,
                profile: None,
                reason: Some(reason),
                counts: None,
                has_reset_tier_anchor: None,
                has_google_internal_anchor: None,
            };
        }
    };
    inspect_scan(&data, target.kind, scan_target(&data, target, Mode::Count))
}

#[cfg(test)]
pub(crate) fn inspect_data(data: &[u8], kind: TargetKind) -> TargetInspection {
    inspect_scan(data, kind, scan(data, kind, Mode::Count))
}

fn inspect_scan(data: &[u8], kind: TargetKind, scan: Scan<'_>) -> TargetInspection {
    let (has_reset_tier_anchor, has_google_internal_anchor) = js_anchor_flags(data, kind);
    match scan {
        Scan::LegacyX64V1 => TargetInspection {
            state: BinaryState::PartiallyPatched,
            profile: Some("agy-x64-long-v1"),
            reason: Some("legacy_x64_v1"),
            counts: None,
            has_reset_tier_anchor,
            has_google_internal_anchor,
        },
        Scan::LegacyX64Diagnostic => TargetInspection {
            state: BinaryState::PartiallyPatched,
            profile: Some("agy-x64-backend-v4"),
            reason: Some("legacy_x64_diagnostic"),
            counts: None,
            has_reset_tier_anchor,
            has_google_internal_anchor,
        },
        Scan::Plan(Ok(p)) => {
            let state = state_from_counts(p.changes, p.existing);
            TargetInspection {
                state,
                profile: known_profile(&p.profile),
                reason: (state == BinaryState::Unknown).then_some("no_pattern_match"),
                counts: (state == BinaryState::Unknown).then_some(MatchCounts {
                    matches: Some(p.changes + p.existing),
                    core: None,
                    login: None,
                }),
                has_reset_tier_anchor,
                has_google_internal_anchor,
            }
        }
        Scan::Plan(Err(error)) => {
            let (profile, reason, counts) = classify_scan_error(&error);
            TargetInspection {
                state: BinaryState::Unknown,
                profile,
                reason: Some(reason),
                counts,
                has_reset_tier_anchor,
                has_google_internal_anchor,
            }
        }
    }
}

fn ensure_file_closed(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let holders = crate::system::file_lock::holders(&[path.to_path_buf()])?;
        if !holders.is_empty() {
            return Err(format!(
                "Закройте Antigravity перед изменением файлов: {}",
                holders.join(", ")
            ));
        }
    }
    let _ = path;
    Ok(())
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} — символическая ссылка; укажите путь к исполняемому файлу, чтобы сохранить связь с обновлениями",
            path.display()
        ));
    }
    Ok(())
}

/// Signing is done on a temporary copy, before backup metadata and replacement.
fn prepare_for_write(path: &Path, data: Vec<u8>, kind: TargetKind) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    if matches!(kind, TargetKind::LanguageServer | TargetKind::AgyCli) {
        use std::io::Write;
        // This file is read back after signing. Only the final replacement
        // needs to share a volume with the target.
        let mut temp =
            tempfile::NamedTempFile::new_in("/private/tmp").map_err(|e| e.to_string())?;
        temp.write_all(&data).map_err(|e| e.to_string())?;
        let status = crate::system::command::output(
            "codesign",
            [
                "--force",
                "--sign",
                "-",
                "--preserve-metadata=entitlements,requirements,flags",
            ]
            .into_iter()
            .map(std::ffi::OsStr::new)
            .chain([temp.path().as_os_str()]),
        )
        .map_err(|e| e.to_string())?;
        if !status.status.success() {
            return Err(format!(
                "Не удалось подписать временную копию; оригинал сохранён: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            ));
        }
        let verified = crate::system::command::output(
            "codesign",
            ["--verify", "--strict"]
                .into_iter()
                .map(std::ffi::OsStr::new)
                .chain([temp.path().as_os_str()]),
        )
        .map_err(|e| e.to_string())?;
        if !verified.status.success() {
            return Err(format!(
                "Подпись временной копии не прошла проверку: {}",
                String::from_utf8_lossy(&verified.stderr).trim()
            ));
        }
        return fs::read(temp.path()).map_err(|e| e.to_string());
    }
    let _ = (path, kind);
    Ok(data)
}

#[cfg(test)]
fn is_legacy_x64_cli(data: &[u8]) -> bool {
    let Ok(file) = object::File::parse(data) else {
        return false;
    };
    x64_cli_gates_in(&file, data).is_ok_and(|gates| {
        gates.is_some_and(|gates| {
            gates.iter().any(|gate| gate.state == X64GateState::Legacy)
                || (gates.iter().any(|gate| gate.state == X64GateState::Patched)
                    && x64_backend_cli_gates_in(&file, data, &gates)
                        .is_ok_and(|gates| gates.is_some()))
        })
    })
}

fn legacy_cli_backup_matches(original: &[u8], current: &[u8]) -> bool {
    if !plan_binary(original, TargetKind::AgyCli).is_ok_and(|p| p.changes > 0 && p.existing == 0) {
        return false;
    }
    if let Ok(Some(stock_gates)) = x64_cli_gates(original) {
        let Ok(Some(current_gates)) = x64_cli_gates(current) else {
            return false;
        };
        if stock_gates.len() != current_gates.len() {
            return false;
        }
        let mut expected = original.to_vec();
        for (stock_gate, current_gate) in stock_gates.iter().zip(current_gates.iter()) {
            if stock_gate.offset != current_gate.offset {
                return false;
            }
            let (fix, at) = match current_gate.state {
                X64GateState::Stock => continue,
                X64GateState::Legacy => (CLI_GATE_X64_LONG_V1_FIX, 0),
                X64GateState::Patched => (CLI_GATE_X64_LONG_FIX, CLI_GATE_X64_LONG_FIX_AT),
            };
            expected[current_gate.offset + at..current_gate.offset + at + fix.len()]
                .copy_from_slice(fix);
        }
        if expected == current {
            return true;
        }
        if let Ok(file) = object::File::parse(original) {
            let mut with_hub = Cow::Owned(expected);
            for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
                let Some((start, size)) = section.file_range() else {
                    continue;
                };
                let Ok(range) = section_range(start, size) else {
                    return false;
                };
                let Ok(bytes) = section_bytes(&with_hub, &range) else {
                    return false;
                };
                let sites = x64_manager_sites(bytes);
                if rewrite_sites(
                    &mut with_hub,
                    range,
                    sites,
                    MGR_GATE_X64_FIX,
                    0,
                    1,
                    Mode::Apply,
                )
                .is_err()
                {
                    return false;
                }
            }
            if *with_hub == *current {
                return true;
            }
        }
        return false;
    }
    plan_binary_with_cli_profile(original, TargetKind::AgyCli, true)
        .is_ok_and(|p| p.changes == 1 && p.existing == 0 && *p.data == *current)
}

fn legacy_backup_paths(path: &Path) -> Vec<std::path::PathBuf> {
    let mut paths = vec![path.with_extension("bak"), path.with_extension("original")];
    let mut appended = path.as_os_str().to_os_string();
    appended.push(".bak");
    paths.push(appended.into());
    paths
}

fn verified_legacy_cli_backup(path: &Path, current: &[u8]) -> Option<Vec<u8>> {
    legacy_backup_paths(path).into_iter().find_map(|backup| {
        let original = fs::read(backup).ok()?;
        legacy_cli_backup_matches(&original, current).then_some(original)
    })
}

pub fn patch_target(target: &FoundTarget) -> Result<PatchOutcome, String> {
    let _guard = operation_guard();
    forget_cached_states();
    #[cfg(target_os = "macos")]
    let target = &resolve_target(target)?;
    let result = patch_target_locked(target);
    forget_cached_states();
    #[cfg(target_os = "macos")]
    prune_bundle_transactions(target);
    result
}

/// Finished write journals next to the app are no longer needed; pending ones
/// stay for crash recovery (see `macos_app::prune_transactions`).
#[cfg(target_os = "macos")]
fn prune_bundle_transactions(target: &FoundTarget) {
    if let Some(app) = crate::system::macos_app::bundle(&target.path) {
        crate::system::macos_app::prune_transactions(app);
    }
}

#[cfg(target_os = "macos")]
fn resolve_target(target: &FoundTarget) -> Result<FoundTarget, String> {
    let mut target = target.clone();
    target.path =
        crate::system::macos_app::resolved_file(&target.path).map_err(|error| error.to_string())?;
    Ok(target)
}

fn is_vscode_extension_js(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("extension.js"))
}

/// The outcome when a plan has nothing to change.
fn unchanged_outcome(
    existing: usize,
    target: &FoundTarget,
    before: &[u8],
) -> Result<PatchOutcome, String> {
    if existing > 0 {
        Ok(PatchOutcome::AlreadyPatched)
    } else if matches!(target.kind, TargetKind::IdeAsar)
        || (target.kind == TargetKind::IdeMainJs
            && is_vscode_extension_js(&target.path)
            && matches!(
                js_anchor_flags(before, target.kind),
                (Some(false), Some(false))
            ))
    {
        Ok(PatchOutcome::NotApplicable)
    } else {
        Err("Версия/сигнатура не поддерживается; файл не изменён".into())
    }
}

fn patch_target_locked(target: &FoundTarget) -> Result<PatchOutcome, String> {
    crate::system::fs_utils::recover_pending(&target.path)?;
    ensure_not_symlink(&target.path)?;
    #[cfg(target_os = "macos")]
    journal::migrate_app_backup(&target.path)?;
    let mut before = fs::read(&target.path).map_err(|e| e.to_string())?;
    let (legacy_x64_error, mut p) = match scan_target(&before, target, Mode::Apply) {
        Scan::LegacyX64V1 => (
            Some("Обнаружен старый или смешанный патч agy-x64-long-v1, но точный исходный backup не найден; переустановите исходный agy"),
            None,
        ),
        Scan::LegacyX64Diagnostic => (
            Some("Обнаружен старый патч диагностической функции agy x64, но точный исходный backup не найден; переустановите исходный agy"),
            None,
        ),
        Scan::Plan(planned) => {
            let planned = planned.map_err(|e| with_digest(e, &before))?;
            let partial =
                target.kind == TargetKind::AgyCli && planned.changes > 0 && planned.existing > 0;
            // Nothing to write: answer without copying the (borrowed) file.
            if planned.changes == 0 && !partial {
                return unchanged_outcome(planned.existing, target, &before);
            }
            (None, Some(planned.into_owned()))
        }
    };
    let partial_cli = target.kind == TargetKind::AgyCli
        && p.as_ref().is_some_and(|p| p.changes > 0 && p.existing > 0);
    let mut require_continuation = false;
    if legacy_x64_error.is_some() || partial_cli {
        ensure_file_closed(&target.path)?;
        #[cfg(target_os = "macos")]
        crate::system::macos_app::check_unapproved_quarantine(&target.path)?;
        #[cfg(target_os = "macos")]
        crate::system::macos_app::check_write_access(&target.path)?;
        if journal::has_record(&target.path) {
            let original = journal::verified_original(&target.path, &before)?
                .ok_or("Backup старого патча исчез; файл не изменён")?;
            let fresh = plan(&original, target.kind)
                .map_err(|e| with_digest(e, &original))?
                .into_owned();
            if fresh.changes == 0 || fresh.existing > 0 {
                return Err(
                    "Backup agy не содержит чистую исходную версию; обновление отменено".into(),
                );
            }
            // Rebuild every gate from the verified stock baseline. The active
            // record retains that baseline, including after an interrupted write.
            let changes = p.as_ref().map(|p| p.changes).unwrap_or(fresh.changes);
            p = Some(Plan { changes, ..fresh });
            require_continuation = true;
        } else {
            let original = verified_legacy_cli_backup(&target.path, &before).ok_or(
                legacy_x64_error.unwrap_or(
                    "Обнаружен частичный патч agy, но точный исходный backup не найден; переустановите исходный agy",
                ),
            )?;
            let fresh = plan(&original, target.kind)
                .map_err(|e| with_digest(e, &original))?
                .into_owned();
            if fresh.existing != 0 {
                return Err("Backup agy не содержит исходный файл; запись отменена".into());
            }
            crate::system::fs_utils::guarded_write_file(
                &target.path,
                Some(&before),
                Some(&original),
            )?;
            before = original;
            p = Some(fresh);
        }
    }
    let p = p.ok_or("Нет проверенного плана патча")?;
    if p.changes == 0 {
        return unchanged_outcome(p.existing, target, &before);
    }
    ensure_file_closed(&target.path)?;
    #[cfg(target_os = "macos")]
    crate::system::macos_app::check_unapproved_quarantine(&target.path)?;
    #[cfg(target_os = "macos")]
    crate::system::macos_app::check_write_access(&target.path)?;
    let after = prepare_for_write(&target.path, p.data.into_owned(), target.kind)?;
    if require_continuation {
        journal::apply_continuing(&target.path, &before, &after, &p.profile)?;
    } else {
        journal::apply(&target.path, Some(&before), &after, &p.profile)?;
    }
    Ok(PatchOutcome::Changed(p.changes))
}

pub fn restore_target(target: &FoundTarget) -> Result<PatchOutcome, String> {
    let _guard = operation_guard();
    forget_cached_states();
    #[cfg(target_os = "macos")]
    let target = &resolve_target(target)?;
    let result = restore_target_locked(target);
    forget_cached_states();
    #[cfg(target_os = "macos")]
    prune_bundle_transactions(target);
    result
}

/// Read-only list of distinct `agy` CLI binaries when multiple copies are
/// present across discovered targets or `PATH`.
#[allow(dead_code)]
pub fn duplicate_cli_paths(targets: &[FoundTarget]) -> Vec<PathBuf> {
    duplicate_cli_paths_with(targets, &crate::core::detector::cli_paths_in_path())
}

#[allow(dead_code)]
fn duplicate_cli_paths_with(targets: &[FoundTarget], path_clis: &[PathBuf]) -> Vec<PathBuf> {
    let mut combined = crate::core::detector::cli_paths_in_targets(targets);
    for path in path_clis {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if !combined
            .iter()
            .any(|existing| crate::core::detector::same_target_path(existing, &canonical))
        {
            combined.push(canonical);
        }
    }
    if combined.len() > 1 {
        combined
    } else {
        Vec::new()
    }
}

/// Privacy-safe count of duplicate `agy` CLI installations (0 when at most one
/// distinct copy exists).
#[allow(dead_code)]
pub fn duplicate_cli_count(targets: &[FoundTarget]) -> usize {
    duplicate_cli_paths(targets).len()
}

/// Human-readable warning for local UI when more than one `agy` CLI binary is
/// installed (e.g., a stale copy shadowing a newer binary in `PATH`).
#[allow(dead_code)]
pub fn duplicate_cli_warning(targets: &[FoundTarget]) -> Option<String> {
    format_duplicate_cli_warning(&duplicate_cli_paths(targets))
}

#[allow(dead_code)]
fn format_duplicate_cli_warning(paths: &[PathBuf]) -> Option<String> {
    if paths.len() <= 1 {
        return None;
    }
    let list = paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "Обнаружено несколько копий Antigravity CLI ({}): {list}. Устаревшая копия в PATH может перекрывать обновлённую версию.",
        paths.len()
    ))
}

#[cfg(any(windows, test))]
fn pe_has_authenticode_table(data: &[u8]) -> bool {
    if data.len() < 64 || !data.starts_with(b"MZ") {
        return false;
    }
    let pe_offset = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
    let Some(pe_end) = pe_offset.checked_add(24) else {
        return false;
    };
    if pe_end > data.len() || &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return false;
    }
    let opt_size =
        u16::from_le_bytes(data[pe_offset + 20..pe_offset + 22].try_into().unwrap()) as usize;
    let opt_offset = pe_end;
    let Some(opt_end) = opt_offset.checked_add(opt_size) else {
        return false;
    };
    if opt_size < 2 || opt_end > data.len() {
        return false;
    }
    let magic = u16::from_le_bytes(data[opt_offset..opt_offset + 2].try_into().unwrap());
    let (dir_count_rel, cert_dir_rel) = match magic {
        0x10b => (92usize, 128usize), // PE32: NumberOfRvaAndSizes @ 92, Security @ 96 + 4*8
        0x20b => (108usize, 144usize), // PE32+: NumberOfRvaAndSizes @ 108, Security @ 112 + 4*8
        _ => return false,
    };
    if opt_size < cert_dir_rel + 8 {
        return false;
    }
    let dir_count = u32::from_le_bytes(
        data[opt_offset + dir_count_rel..opt_offset + dir_count_rel + 4]
            .try_into()
            .unwrap(),
    );
    if dir_count <= 4 {
        return false;
    }
    let cert_offset = u32::from_le_bytes(
        data[opt_offset + cert_dir_rel..opt_offset + cert_dir_rel + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let cert_size = u32::from_le_bytes(
        data[opt_offset + cert_dir_rel + 4..opt_offset + cert_dir_rel + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    cert_offset > 0
        && cert_size > 0
        && cert_offset
            .checked_add(cert_size)
            .is_some_and(|end| end <= data.len())
}

#[cfg(any(windows, test))]
fn subject_has_google_llc_cn(subject: &str) -> bool {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in subject.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts.into_iter().any(|rdn| {
        rdn.trim().split_once('=').is_some_and(|(key, val)| {
            key.trim().eq_ignore_ascii_case("CN") && val.trim() == "Google LLC"
        })
    })
}

#[cfg(any(target_os = "macos", test))]
fn codesign_output_has_google_team_id(stderr: &str, stdout: &str) -> bool {
    stderr
        .lines()
        .chain(stdout.lines())
        .any(|line| line.trim() == "TeamIdentifier=EQHXZ8M8AV")
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn extract_go_buildinfo_in(file: &object::File<'_>, data: &[u8]) -> Option<Vec<u8>> {
    for section in file.sections() {
        if !matches!(
            section.name(),
            Ok(".go.buildinfo" | "__go_buildinfo" | ".data")
        ) {
            continue;
        }
        let Some((start, size)) = section.file_range() else {
            continue;
        };
        let Ok(range) = section_range(start, size.min(64 * 1024)) else {
            continue;
        };
        let Ok(bytes) = section_bytes(data, &range) else {
            continue;
        };
        if let Some(at) = (0..bytes.len().saturating_sub(31)).step_by(16).find(|&at| {
            bytes[at..].starts_with(b"\xff Go buildinf:")
                && matches!(bytes[at + 14], 4 | 8)
                && bytes[at + 15] & !3 == 0
        }) {
            let end = (at + 256).min(bytes.len());
            return Some(bytes[at..end].to_vec());
        }
    }
    None
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn has_any_patched_signature_in(file: &object::File<'_>, data: &[u8]) -> bool {
    let patterns = [
        regex_mgr_x64_patched(),
        regex_mgr_arm64_patched(),
        regex_cli_arm64_patched(),
        regex_cli_arm64_plan_patched(),
        regex_cli_x64_long_patched(),
        regex_cli_x64_backend_patched(),
        regex_cli_x64_plan_patched(),
        regex_cli_x64_long_v1_patched(),
    ];
    for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let Some((start, size)) = section.file_range() else {
            continue;
        };
        let Ok(range) = section_range(start, size) else {
            return true;
        };
        let Ok(bytes) = section_bytes(data, &range) else {
            return true;
        };
        if patterns.iter().any(|re| re.is_match(bytes)) {
            return true;
        }
        // The v2 core gate is recognised by instruction shape, not by a byte
        // pattern, so a rollback must not treat it as an unpatched Go binary.
        let Ok(base) = usize::try_from(start) else {
            return true;
        };
        if arm64_core_gates(bytes, base)
            .iter()
            .any(|gate| gate.patched)
        {
            return true;
        }
    }
    false
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_is_clean_go_elf(data: &[u8]) -> bool {
    let Ok(file) = object::File::parse(data) else {
        return false;
    };
    file.format() == object::BinaryFormat::Elf
        && extract_go_buildinfo_in(&file, data).is_some()
        && !has_any_patched_signature_in(&file, data)
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_has_retired_record(path: &Path) -> bool {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".ag-backups");
    let dir = path.with_file_name(name);
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".record.json"))
    })
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_is_verified_stock_update(data: &[u8], original: &[u8]) -> bool {
    if data == original || !linux_is_clean_go_elf(data) {
        return false;
    }
    let Ok(file) = object::File::parse(data) else {
        return false;
    };
    let Some(cur_buildinfo) = extract_go_buildinfo_in(&file, data) else {
        return false;
    };
    let orig_buildinfo = object::File::parse(original)
        .ok()
        .and_then(|orig_file| extract_go_buildinfo_in(&orig_file, original));
    data.len() != original.len() || orig_buildinfo.as_deref() != Some(cur_buildinfo.as_slice())
}

fn is_verified_vendor_stock(path: &Path, data: &[u8], kind: TargetKind) -> bool {
    if !matches!(kind, TargetKind::LanguageServer | TargetKind::AgyCli) {
        return false;
    }
    #[cfg(windows)]
    {
        if !pe_has_authenticode_table(data) {
            return false;
        }
        let Some(path_str) = path.to_str() else {
            return false;
        };
        if path_str.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
            return false;
        }
        let escaped = path_str.replace('\'', "''");
        let script = format!(
            "$sig = Get-AuthenticodeSignature -LiteralPath '{escaped}'; \
             if ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate) {{ \
                 Write-Output $sig.SignerCertificate.Subject \
             }}"
        );
        let Ok(output) = crate::system::powershell::output(&script) else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .any(|line| subject_has_google_llc_cn(line.trim()))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = data;
        let verify = crate::system::command::output(
            "codesign",
            ["--verify", "--strict", "--"]
                .into_iter()
                .map(std::ffi::OsStr::new)
                .chain([path.as_os_str()]),
        );
        if !verify.is_ok_and(|out| out.status.success()) {
            return false;
        }
        let Ok(details) = crate::system::command::output(
            "codesign",
            ["-dv", "--verbose=2", "--"]
                .into_iter()
                .map(std::ffi::OsStr::new)
                .chain([path.as_os_str()]),
        ) else {
            return false;
        };
        if !details.status.success() {
            return false;
        }
        let stderr = String::from_utf8_lossy(&details.stderr);
        let stdout = String::from_utf8_lossy(&details.stdout);
        codesign_output_has_google_team_id(&stderr, &stdout)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match journal::read_original(path) {
            Ok(Some(Some(original))) => linux_is_verified_stock_update(data, &original),
            Ok(None) => linux_has_retired_record(path) && linux_is_clean_go_elf(data),
            _ => false,
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, data);
        false
    }
}

fn restore_target_locked(target: &FoundTarget) -> Result<PatchOutcome, String> {
    restore_target_locked_with(target, is_verified_vendor_stock)
}

fn restore_target_locked_with(
    target: &FoundTarget,
    verify_vendor_stock: impl Fn(&Path, &[u8], TargetKind) -> bool,
) -> Result<PatchOutcome, String> {
    crate::system::fs_utils::recover_pending(&target.path)?;
    ensure_not_symlink(&target.path)?;
    ensure_file_closed(&target.path)?;
    #[cfg(target_os = "macos")]
    journal::migrate_app_backup(&target.path)?;
    let before = fs::read(&target.path).map_err(|e| e.to_string())?;
    let current_state = state_for_scan(scan_target(&before, target, Mode::Count));
    if current_state == BinaryState::Stock {
        // The updater has already replaced patched bytes with a known clean
        // executable. Retire the old record while keeping historical backups.
        journal::retire(&target.path, Some(&before))?;
        return Ok(PatchOutcome::AlreadyStock);
    }
    if current_state == BinaryState::Unknown
        && verify_vendor_stock(&target.path, &before, target.kind)
    {
        if journal::has_record(&target.path) {
            // The updater replaced a previously patched file with an authentic
            // vendor binary whose version is not yet recognized. Retire the stale
            // rollback journal while keeping historical backup files archived.
            journal::retire(&target.path, Some(&before))?;
            return Ok(PatchOutcome::SupersededByUpdate);
        }
        return Ok(PatchOutcome::AlreadyStock);
    }
    #[cfg(target_os = "macos")]
    if journal::has_record(&target.path) {
        crate::system::macos_app::check_write_access(&target.path)?;
    }
    if target.kind == TargetKind::AgyCli
        && journal::has_record(&target.path)
        && matches!(
            current_state,
            BinaryState::Patched | BinaryState::PartiallyPatched
        )
    {
        let original = journal::verified_original(&target.path, &before)?
            .ok_or("Backup патча исчез; откат отменён")?;
        if state_for_data(&original, target.kind) != BinaryState::Stock {
            return Err("Backup agy содержит частичный/неизвестный патч; восстановите исходную версию приложения".into());
        }
    }
    if journal::restore(&target.path)? {
        return Ok(PatchOutcome::Restored);
    }
    if matches!(target.kind, TargetKind::IdeAsar | TargetKind::IdeMainJs)
        && plan(&before, target.kind).is_ok_and(|p| p.changes == 0 && p.existing == 0)
    {
        return Ok(PatchOutcome::NotApplicable);
    }
    // Legacy backups are accepted only when they reproduce the current bytes.
    for backup in legacy_backup_paths(&target.path) {
        if let Ok(original) = fs::read(&backup) {
            let current_matches = plan(&original, target.kind)
                .is_ok_and(|p| p.changes > 0 && p.existing == 0 && *p.data == *before);
            let old_cli_matches =
                target.kind == TargetKind::AgyCli && legacy_cli_backup_matches(&original, &before);
            if current_matches || old_cli_matches {
                #[cfg(target_os = "macos")]
                crate::system::macos_app::check_write_access(&target.path)?;
                crate::system::fs_utils::guarded_write_file(
                    &target.path,
                    Some(&before),
                    Some(&original),
                )?;
                return Ok(PatchOutcome::Restored);
            }
        }
    }
    Err("Нет backup, соответствующего текущей версии. Файл сохранён; восстановите точную версию приложения.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_plan_fields_are_idempotent_and_count_partial_files() {
        let stock = pe_fixture(b"ineligible abc ineligible", 0x8664);
        let first = plan_app_fields(&stock, Mode::Apply).unwrap();
        assert!(first.changes >= 2);
        assert_eq!(first.existing, 0);
        let counted = plan_app_fields(&first.data, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (0, first.changes));
        let second = plan_app_fields(&first.data, Mode::Apply).unwrap();
        assert_eq!(second.changes, 0);
        assert_eq!(&*second.data, &*first.data);
        let mixed = pe_fixture(b"ineligible abc inexigible", 0x8664);
        let partial = plan_app_fields(&mixed, Mode::Count).unwrap();
        assert!(partial.changes > 0);
        assert_eq!(partial.changes, partial.existing);
        assert!(plan_app_fields(b"not an executable ineligible", Mode::Apply).is_err());
        let missing = pe_fixture(b"unrelated", 0x8664);
        assert!(plan_app_fields(&missing, Mode::Apply).is_err());
    }

    #[test]
    fn app_plan_fixture_patch_and_exact_restore() {
        let Some(root) = std::env::var_os("AG_APP_FIXTURE") else {
            return;
        };
        let source = PathBuf::from(root).join("resources");
        let temp = tempfile::tempdir().unwrap();
        let resources = temp.path().join("resources");
        let bin = resources.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::copy(source.join("app.asar"), resources.join("app.asar")).unwrap();
        let path = bin.join("language_server.exe");
        fs::copy(source.join("bin/language_server.exe"), &path).unwrap();
        let target = FoundTarget {
            path: path.clone(),
            kind: TargetKind::LanguageServer,
            name: "App".into(),
        };
        assert!(uses_app_plan_profile(&target));
        let original = fs::read(&path).unwrap();
        assert_eq!(check_target_state(&target), BinaryState::Stock);
        assert!(matches!(patch_target(&target).unwrap(), PatchOutcome::Changed(n) if n > 0));
        assert_eq!(check_target_state(&target), BinaryState::Patched);
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(path).unwrap(), original);
    }
    fn x64_backend_fixture() -> Vec<u8> {
        let mut code = vec![0x90; 512];
        let helper =
            b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        code[32..32 + helper.len()].copy_from_slice(helper);
        let hub = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        code[64..64 + hub.len()].copy_from_slice(hub);
        let gate = b"\x48\x85\xc0\x0f\x85\x00\x01\x00\x00\x48\x85\xc9\x0f\x84\x80\x00\x00\x00\x80\x79\x08\x00\x0f\x85\x76\x00\x00\x00\x48\x89\xc8\x90\xe8\x00\x00\x00\x00";
        code[96..96 + gate.len()].copy_from_slice(gate);
        code[96 + 33..96 + 37].copy_from_slice(&(-133i32).to_le_bytes());
        pe_fixture(&code, 0x8664)
    }

    #[test]
    fn x64_backend_patches_the_login_gate_and_preserves_diagnostics_and_error_handling() {
        let stock = x64_backend_fixture();
        let plan = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        assert_eq!((plan.changes, plan.existing), (2, 0));
        assert_eq!(plan.profile, "agy-x64-backend-v4");
        assert_eq!(&plan.data[512 + 32..512 + 51], &stock[512 + 32..512 + 51]);
        assert_eq!(&plan.data[512 + 96..512 + 114], &stock[512 + 96..512 + 114]);
        assert_eq!(&plan.data[512 + 114..512 + 118], CLI_GATE_X64_LONG_FIX);
        assert_eq!(
            &plan.data[512 + 118..512 + 133],
            &stock[512 + 118..512 + 133]
        );
        let repeated = plan_binary(&plan.data, TargetKind::AgyCli).unwrap();
        assert_eq!((repeated.changes, repeated.existing), (0, 2));
        assert_eq!(repeated.data, plan.data);
        for index in [96 + 5, 96 + 14, 96 + 24, 96 + 33] {
            let mut invalid = stock.clone();
            invalid[512 + index..512 + index + 4].copy_from_slice(&i32::MAX.to_le_bytes());
            assert!(plan_binary(&invalid, TargetKind::AgyCli).is_err());
        }
        let mut duplicate = stock.clone();
        duplicate[512 + 160..512 + 197].copy_from_slice(&stock[512 + 96..512 + 133]);
        duplicate[512 + 193..512 + 197].copy_from_slice(&(-197i32).to_le_bytes());
        assert!(plan_binary(&duplicate, TargetKind::AgyCli).is_err());

        // Shifted Go prologue within the bounded window still matches; outside is rejected.
        let mut shifted = vec![0x90; 512];
        let helper =
            b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        shifted[40..40 + helper.len()].copy_from_slice(helper);
        let hub = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        shifted[64..64 + hub.len()].copy_from_slice(hub);
        let gate = b"\x48\x85\xc0\x0f\x85\x00\x01\x00\x00\x48\x85\xc9\x0f\x84\x80\x00\x00\x00\x80\x79\x08\x00\x0f\x85\x76\x00\x00\x00\x48\x89\xc8\x90\xe8\x00\x00\x00\x00";
        shifted[96..96 + gate.len()].copy_from_slice(gate);
        shifted[96 + 33..96 + 37].copy_from_slice(&(-133i32).to_le_bytes());
        let shifted_pe = pe_fixture(&shifted, 0x8664);
        let shifted_plan = plan_binary(&shifted_pe, TargetKind::AgyCli).unwrap();
        assert_eq!(shifted_plan.profile, "agy-x64-backend-v4");

        let mut too_far = vec![0x90; 512];
        too_far[72..72 + helper.len()].copy_from_slice(helper);
        too_far[96..96 + gate.len()].copy_from_slice(gate);
        too_far[96 + 33..96 + 37].copy_from_slice(&(-133i32).to_le_bytes());
        assert!(plan_binary(&pe_fixture(&too_far, 0x8664), TargetKind::AgyCli).is_err());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn x64_backend_replaces_the_old_diagnostic_patch_from_a_verified_backup() {
        let stock = x64_backend_fixture();
        let fresh = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        let mut old = stock.clone();
        old[512 + 32 + 9..512 + 32 + 13].copy_from_slice(CLI_GATE_X64_LONG_FIX);
        old[512 + 64..512 + 70].copy_from_slice(MGR_GATE_X64_FIX);
        assert_eq!(
            state_for_data(&old, TargetKind::AgyCli),
            BinaryState::PartiallyPatched
        );
        let directory = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: directory.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        fs::write(&target.path, &old).unwrap();
        let error = patch_target(&target).unwrap_err();
        assert!(error.contains("диагностической функции"), "{error}");
        assert_eq!(fs::read(&target.path).unwrap(), old);
        let legacy_bak = target.path.with_extension("bak");
        fs::write(&legacy_bak, &stock).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        assert_eq!(fs::read(&target.path).unwrap(), fresh.data.as_ref());
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
        fs::remove_file(&legacy_bak).unwrap();
        fs::remove_dir_all(directory.path().join("agy.exe.ag-backups")).unwrap();
        fs::write(&target.path, &stock).unwrap();
        journal::apply(&target.path, Some(&stock), &old, "agy-x64-cli-hub-v3").unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        assert_eq!(fs::read(&target.path).unwrap(), fresh.data.as_ref());
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[test]
    fn x64_hub_gate_upgrade_is_transactional_and_reversible() {
        let cli = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let hub = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let stock = pe_fixture(&[cli.as_slice(), hub.as_slice()].concat(), 0x8664);
        let p = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        assert_eq!((p.changes, p.existing), (2, 0));
        assert_eq!(p.profile, "agy-x64-cli-hub-v3");
        assert_eq!(
            plan_binary(&p.data, TargetKind::AgyCli).unwrap().existing,
            2
        );
        let mut old = stock.clone();
        old[521..525].copy_from_slice(CLI_GATE_X64_LONG_FIX);
        assert_eq!(
            state_for_data(&old, TargetKind::AgyCli),
            BinaryState::PartiallyPatched
        );
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        fs::write(&target.path, &old).unwrap();
        assert!(patch_target(&target).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), old);
        journal::apply(&target.path, Some(&old), &stock, "fixture-reset").unwrap();
        journal::retire(&target.path, Some(&stock)).unwrap();
        journal::apply(&target.path, Some(&stock), &old, "agy-x64-long-v2").unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
        let ambiguous = pe_fixture(
            &[cli.as_slice(), hub.as_slice(), hub.as_slice()].concat(),
            0x8664,
        );
        assert!(plan_binary(&ambiguous, TargetKind::AgyCli).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlink_target_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.js");
        let link = dir.path().join("main.js");
        let original = b"x.resetIsTierGCPTos(),x.isGoogleInternal;";
        fs::write(&real, original).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let target = FoundTarget {
            path: link.clone(),
            kind: TargetKind::IdeMainJs,
            name: "main.js".into(),
        };
        assert!(patch_target(&target).is_err());
        assert!(restore_target(&target).is_err());
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&real).unwrap(), original);
    }
    #[test]
    fn unrelated_valid_asar_is_skipped_but_damaged_archive_is_not_called_restored() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("app.asar"),
            kind: TargetKind::IdeAsar,
            name: "fixture".into(),
        };
        let header = b"{\"files\":{}}";
        let mut bytes = vec![];
        for value in [4u32, 20, 16, header.len() as u32] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(header);
        bytes.resize(28, 0);
        fs::write(&target.path, &bytes).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::NotApplicable);
        assert_eq!(
            restore_target(&target).unwrap(),
            PatchOutcome::NotApplicable
        );
        assert_eq!(fs::read(&target.path).unwrap(), bytes);
        fs::write(&target.path, b"broken archive").unwrap();
        assert!(restore_target(&target).is_err());
    }
    fn macho_fixture(code: &[u8], cpu: u32) -> Vec<u8> {
        let mut data = vec![0u8; 1024];
        // mach_header_64 + LC_SEGMENT_64 + one executable __text section.
        for (offset, value) in [
            (0, 0xfeedfacfu32),
            (4, cpu),
            (12, 2),
            (16, 1),
            (20, 152),
            (32, 0x19),
            (36, 152),
            (88, 7),
            (92, 5),
            (96, 1),
            (152, 512),
            (156, 2),
            (168, 0x80000400),
        ] {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [(64, 1024u64), (80, 1024), (144, code.len() as u64)] {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        data[40..46].copy_from_slice(b"__TEXT");
        data[104..110].copy_from_slice(b"__text");
        data[120..126].copy_from_slice(b"__TEXT");
        data[512..512 + code.len()].copy_from_slice(code);
        data
    }

    #[test]
    fn macho_core_profiles_support_both_architectures_and_reject_unknown_x64_cli() {
        let x64 = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let arm64 = b"\x03\x20\x40\x39\x03\x00\x00\x36\x00\x00\x00\x00\x03\x10\x06\xa9";
        for (code, cpu) in [(x64.as_slice(), 0x01000007), (arm64.as_slice(), 0x0100000c)] {
            let original = macho_fixture(code, cpu);
            let patched = plan_binary(&original, TargetKind::LanguageServer).unwrap();
            assert_eq!((patched.changes, patched.existing), (1, 0));
            assert_eq!(&patched.data[..512], &original[..512]);
            let repeated = plan_binary(&patched.data, TargetKind::LanguageServer).unwrap();
            assert_eq!((repeated.changes, repeated.existing), (0, 1));
            assert_eq!(repeated.data, patched.data);
        }
        assert!(plan_binary(&macho_fixture(x64, 0x01000007), TargetKind::AgyCli).is_err());
        let cli = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let macho = macho_fixture(cli, 0x01000007);
        let patched = plan_binary(&macho, TargetKind::AgyCli).unwrap();
        assert_eq!((patched.changes, patched.existing), (1, 0));
        assert_eq!(&patched.data[512 + 9..512 + 13], b"\x90\x90\x90\x90");
        assert_eq!(&patched.data[512..512 + 9], &cli[..9]);
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!((repeated.changes, repeated.existing), (0, 1));
    }

    #[test]
    fn x64_cli_patches_every_copy_of_the_same_gate() {
        let gate =
            b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00\x11\x22";
        let other =
            b"\x48\x85\xc0\x0f\x84\x22\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x18\x00\x00\x00\x33\x44";
        let original = macho_fixture(&[gate.as_slice(), other.as_slice()].concat(), 0x01000007);
        let patched = plan_binary(&original, TargetKind::AgyCli).unwrap();
        assert_eq!(patched.profile, "agy-x64-long-v2");
        assert_eq!((patched.changes, patched.existing), (2, 0));
        assert_eq!(&patched.data[512 + 9..512 + 13], b"\x90\x90\x90\x90");
        assert_eq!(
            &patched.data[512 + 21 + 9..512 + 21 + 13],
            b"\x90\x90\x90\x90"
        );
        let again = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!((again.changes, again.existing), (0, 2));
        assert_eq!(again.data, patched.data);
        let three = macho_fixture(
            &[gate.as_slice(), other.as_slice(), gate.as_slice()].concat(),
            0x01000007,
        );
        assert!(plan_binary(&three, TargetKind::AgyCli).is_err());
        let mut wrong_target = gate.to_vec();
        wrong_target[15] = 1;
        let error = plan_binary(
            &macho_fixture(&wrong_target, 0x01000007),
            TargetKind::AgyCli,
        )
        .err()
        .unwrap();
        assert!(error.contains("разные адреса"));
    }

    fn x64_backend_v5_fixture() -> Vec<u8> {
        let mut code = vec![0x90; 512];
        // 1.5.28 IneligibilityFromResult diagnostic gate (23 bytes, with 4-byte alignment NOP)
        // je +0x0e (9 + 14 = 23), jne +0x00 (23 + 0 = 23)
        let helper = b"\x48\x85\xc0\x0f\x84\x0e\x00\x00\x00\x80\x78\x08\x00\x0f\x1f\x40\x00\x0f\x85\x00\x00\x00\x00";
        code[48..48 + helper.len()].copy_from_slice(helper);
        // PersonalAuthValidator.Validate (hub gate) preceded by `test rbx,rbx; jne +0x10`
        // to prove Validate's shape is never mistaken for an x64 CLI diagnostic gate.
        let hub =
            b"\x48\x85\xdb\x75\x10\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        code[80..80 + hub.len()].copy_from_slice(hub);
        // 1.5.28 handleAuthResult.func1 login gate (36 bytes, no 0x90 before call)
        // err = +0x99, ok = +0x82 (both inside 512-byte .text)
        let login = b"\x48\x85\xc0\x0f\x85\x90\x00\x00\x00\x48\x85\xc9\x0f\x84\x70\x00\x00\x00\x80\x79\x08\x00\x0f\x85\x66\x00\x00\x00\x48\x89\xc8\xe8\x00\x00\x00\x00";
        let login_off = 128usize;
        code[login_off..login_off + login.len()].copy_from_slice(login);
        let login_rel = 16i32 - (login_off + login.len()) as i32; // calls helper prologue at 16 (32 bytes before helper at 48)
        code[login_off + login.len() - 4..login_off + login.len()]
            .copy_from_slice(&login_rel.to_le_bytes());
        // 1.5.28 checkConsumerPlanEligibility plan gate (62 bytes)
        let mut plan = Vec::with_capacity(62);
        plan.extend_from_slice(b"\x48\x85\xc0\x0f\x85\x90\x00\x00\x00"); // err = 192+9+0x90 = 345
        plan.extend_from_slice(b"\x48\x85\xc9\x0f\x84\x80\x00\x00\x00"); // ok = 192+18+0x80 = 338
        plan.extend_from_slice(b"\x80\x79\x08\x00\x0f\x85\x76\x00\x00\x00"); // ok = 192+28+0x76 = 338
        plan.extend_from_slice(b"\x48\x8b\x94\x24\x78\x01\x00\x00"); // mov rdx,[rsp+0x178]
        plan.extend_from_slice(b"\x48\x8b\x02\xff\xd0"); // mov rax,[rdx]; call rax
        plan.extend_from_slice(b"\x84\xc0\x0f\x85\x60\x00\x00\x00"); // test al,al; jne +0x60 -> 192+49+0x60 = 337
        plan.extend_from_slice(b"\x48\x8b\x84\x24\x88\x00\x00\x00"); // mov rax,[rsp+0x88]
        plan.extend_from_slice(b"\xe8\x00\x00\x00\x00"); // call IneligibilityFromResult
        assert_eq!(plan.len(), 62);
        let plan_off = 192usize;
        code[plan_off..plan_off + plan.len()].copy_from_slice(&plan);
        let plan_rel = 16i32 - (plan_off + plan.len()) as i32;
        code[plan_off + plan.len() - 4..plan_off + plan.len()]
            .copy_from_slice(&plan_rel.to_le_bytes());
        pe_fixture(&code, 0x8664)
    }

    #[test]
    fn x64_backend_v5_patches_1_5_28_login_plan_and_hub_gates() {
        let stock = x64_backend_v5_fixture();
        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        assert_eq!(patched.profile, "agy-x64-backend-v5");
        assert_eq!((patched.changes, patched.existing), (3, 0));
        // Diagnostic helper stays untouched.
        assert_eq!(
            &patched.data[512 + 48..512 + 71],
            &stock[512 + 48..512 + 71]
        );
        // Login gate, plan gate, and hub gate are all patched.
        assert_eq!(
            &patched.data[512 + 128 + 18..512 + 128 + 22],
            CLI_GATE_X64_LONG_FIX
        );
        assert_eq!(
            &patched.data[512 + 192 + 18..512 + 192 + 22],
            CLI_GATE_X64_LONG_FIX
        );
        assert_eq!(&patched.data[512 + 85..512 + 91], MGR_GATE_X64_FIX);
        assert_eq!(
            stock
                .iter()
                .zip(patched.data.iter())
                .filter(|(a, b)| a != b)
                .count(),
            4 + 4 + 5
        );
        let counted = plan_binary_mode(&stock, TargetKind::AgyCli, false, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (3, 0));
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!(repeated.profile, "agy-x64-backend-v5");
        assert_eq!((repeated.changes, repeated.existing), (0, 3));
        assert_eq!(repeated.data, patched.data);
        // Legacy v1 on the 23-byte diagnostic gate still migrates cleanly.
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap();
        assert_eq!(legacy.profile, "agy-x64-long-v1");
        assert_eq!((legacy.changes, legacy.existing), (1, 0));
        assert!(is_legacy_x64_cli(&legacy.data));
        assert_eq!(
            state_for_data(&legacy.data, TargetKind::AgyCli),
            BinaryState::PartiallyPatched
        );
        assert!(legacy_cli_backup_matches(&stock, &legacy.data));
        // Bad plan skip branch or callee target is rejected.
        for bad_at in [192 + 45, 192 + 58] {
            let mut invalid = stock.clone();
            invalid[512 + bad_at..512 + bad_at + 4].copy_from_slice(&i32::MAX.to_le_bytes());
            assert!(plan_binary(&invalid, TargetKind::AgyCli).is_err());
        }
        // Plan gate without login gate is rejected.
        let mut no_login = stock.clone();
        no_login[512 + 128..512 + 164].fill(0x90);
        assert!(plan_binary(&no_login, TargetKind::AgyCli).is_err());
        // Linux smart-rollback signature check sees the patched plan gate.
        let mut plan_only_patched = stock.clone();
        plan_only_patched[512 + 192 + 18..512 + 192 + 22].copy_from_slice(CLI_GATE_X64_LONG_FIX);
        let parsed = object::File::parse(plan_only_patched.as_slice()).unwrap();
        assert!(has_any_patched_signature_in(&parsed, &plan_only_patched));
        let parsed_stock = object::File::parse(stock.as_slice()).unwrap();
        assert!(!has_any_patched_signature_in(&parsed_stock, &stock));
        assert_eq!(
            known_profile("agy-x64-backend-v5"),
            Some("agy-x64-backend-v5")
        );
    }

    #[test]
    #[ignore = "set AGY_X64_FIXTURE to an extracted official agy binary"]
    fn official_x64_cli_fixture_patches_supported_gates() {
        let path = std::path::PathBuf::from(std::env::var("AGY_X64_FIXTURE").unwrap());
        let gates = std::env::var("AGY_X64_GATE_COUNT")
            .unwrap_or_else(|_| "2".into())
            .parse::<usize>()
            .unwrap();
        assert!((1..=2).contains(&gates));
        let targets = crate::core::detector::find_targets_in_path(&path);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, TargetKind::AgyCli);
        let stock = fs::read(path).unwrap();
        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        if let Ok(expected_profile) = std::env::var("AGY_X64_EXPECTED_PROFILE") {
            assert_eq!(patched.profile, expected_profile);
        }
        let hub = plan_binary(&stock, TargetKind::LanguageServer).ok();
        let hub_count = hub.as_ref().map_or(0, |p| p.changes);
        let hub_bytes = hub.as_ref().map_or(0, |p| {
            stock
                .iter()
                .zip(p.data.iter())
                .filter(|(a, b)| a != b)
                .count()
        });
        assert_eq!((patched.changes, patched.existing), (gates + hub_count, 0));
        let counted = plan_binary_mode(&stock, TargetKind::AgyCli, false, Mode::Count).unwrap();
        assert_eq!(
            (counted.changes, counted.existing),
            (patched.changes, patched.existing)
        );
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        assert_eq!(
            stock
                .iter()
                .zip(patched.data.iter())
                .filter(|(a, b)| a != b)
                .count(),
            gates * 4 + hub_bytes
        );
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!(
            (repeated.changes, repeated.existing),
            (0, gates + hub_count)
        );
        assert_eq!(repeated.data, patched.data);
        // Optional artifact for live testing in a separate VM. Never overwrite
        // the official input fixture, including through a symlink.
        if let Some(output) = std::env::var_os("AGY_X64_PATCH_OUTPUT") {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
                .unwrap();
            file.write_all(&patched.data).unwrap();
        }
        drop(repeated);
        drop(patched);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap();
        assert_eq!((legacy.changes, legacy.existing), (1, 0));
        // Actual official Mach-O copies exercise codesigning and guarded I/O
        // in macOS CI, with exact stock rollback after a v1 migration.
        for migrate in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let target = FoundTarget {
                path: dir.path().join("agy"),
                kind: TargetKind::AgyCli,
                name: "agy".into(),
            };
            fs::write(&target.path, &stock).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target.path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            if migrate {
                let signed =
                    prepare_for_write(&target.path, legacy.data.to_vec(), target.kind).unwrap();
                journal::apply(&target.path, Some(&stock), &signed, "agy-x64-long-v1").unwrap();
            }
            assert_eq!(
                patch_target(&target).unwrap(),
                PatchOutcome::Changed(gates + hub_count)
            );
            assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
            assert_eq!(fs::read(&target.path).unwrap(), stock);
        }
    }

    #[test]
    fn legacy_x64_cli_requires_an_exact_backup_to_restore() {
        let code = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let stock = pe_fixture(code, 0x8664);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
            .unwrap()
            .data
            .into_owned();
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        fs::write(&target.path, &legacy).unwrap();
        fs::write(target.path.with_extension("bak"), b"wrong backup").unwrap();
        assert!(restore_target(&target).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), legacy);
        fs::write(target.path.with_extension("bak"), &stock).unwrap();
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn legacy_x64_cli_migrates_from_verified_backup_and_restores_stock() {
        let code = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let stock = pe_fixture(code, 0x8664);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
            .unwrap()
            .data
            .into_owned();
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        fs::write(&target.path, &legacy).unwrap();
        let error = patch_target(&target).unwrap_err();
        assert!(error.contains("agy-x64-long-v1"));
        assert_eq!(fs::read(&target.path).unwrap(), legacy);
        fs::write(target.path.with_extension("bak"), &stock).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn legacy_x64_cli_migrates_through_journal() {
        let code = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let stock = pe_fixture(code, 0x8664);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
            .unwrap()
            .data
            .into_owned();
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        fs::write(&target.path, &stock).unwrap();
        journal::apply(&target.path, Some(&stock), &legacy, "agy-x64-long-v1").unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    fn two_gate_x64_fixture() -> Vec<u8> {
        let gate = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let mut code = vec![0xcc; 80];
        code[..gate.len()].copy_from_slice(gate);
        code[48..48 + gate.len()].copy_from_slice(gate);
        pe_fixture(&code, 0x8664)
    }

    fn mixed_x64_fixture(stock: &[u8], second: X64GateState) -> Vec<u8> {
        let mut mixed = stock.to_vec();
        mixed[512..512 + CLI_GATE_X64_LONG_V1_FIX.len()].copy_from_slice(CLI_GATE_X64_LONG_V1_FIX);
        match second {
            X64GateState::Stock => {}
            X64GateState::Legacy => mixed[560..560 + CLI_GATE_X64_LONG_V1_FIX.len()]
                .copy_from_slice(CLI_GATE_X64_LONG_V1_FIX),
            X64GateState::Patched => {
                mixed[569..569 + CLI_GATE_X64_LONG_FIX.len()].copy_from_slice(CLI_GATE_X64_LONG_FIX)
            }
        }
        mixed
    }

    #[test]
    fn x64_cli_mixed_v1_variants_are_partial_and_exact_backup_validation_counts_every_gate() {
        let stock = two_gate_x64_fixture();
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap();
        assert_eq!((legacy.changes, legacy.existing), (2, 0));
        for second in [
            X64GateState::Stock,
            X64GateState::Legacy,
            X64GateState::Patched,
        ] {
            let mixed = mixed_x64_fixture(&stock, second);
            assert!(is_legacy_x64_cli(&mixed));
            assert_eq!(
                state_for_data(&mixed, TargetKind::AgyCli),
                BinaryState::PartiallyPatched
            );
            assert!(plan_binary(&mixed, TargetKind::AgyCli).is_err());
            assert!(legacy_cli_backup_matches(&stock, &mixed));
            assert!(!legacy_cli_backup_matches(&mixed, &mixed));
            let mut changed = mixed.clone();
            changed[900] = 1;
            assert!(!legacy_cli_backup_matches(&stock, &changed));
            // A changed jump displacement cannot be legitimized by a stock
            // backup even when the v1 pattern has erased the null branch.
            changed = mixed;
            changed[527] = 1;
            assert!(!legacy_cli_backup_matches(&stock, &changed));
        }
        // Do not interpret markers in data sections as executable gates.
        let mut decoy = stock.clone();
        decoy[1024..1033].copy_from_slice(CLI_GATE_X64_LONG_V1_FIX);
        assert!(!is_legacy_x64_cli(&decoy));
        assert_eq!(plan_binary(&decoy, TargetKind::AgyCli).unwrap().changes, 2);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn mixed_x64_cli_refuses_missing_or_partial_backup_and_migrates_with_verified_baseline() {
        let stock = two_gate_x64_fixture();
        for second in [
            X64GateState::Stock,
            X64GateState::Legacy,
            X64GateState::Patched,
        ] {
            for recorded in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let target = FoundTarget {
                    path: dir.path().join("agy.exe"),
                    kind: TargetKind::AgyCli,
                    name: "agy".into(),
                };
                let mixed = mixed_x64_fixture(&stock, second);
                if recorded {
                    fs::write(&target.path, &stock).unwrap();
                    journal::apply(&target.path, Some(&stock), &mixed, "agy-x64-long-v1").unwrap();
                } else {
                    fs::write(&target.path, &mixed).unwrap();
                    assert!(patch_target(&target).is_err());
                    assert_eq!(fs::read(&target.path).unwrap(), mixed);
                    assert!(!journal::has_record(&target.path));
                    fs::write(target.path.with_extension("bak"), &mixed).unwrap();
                    assert!(patch_target(&target).is_err());
                    assert_eq!(fs::read(&target.path).unwrap(), mixed);
                    fs::write(target.path.with_extension("bak"), &stock).unwrap();
                }
                assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
                assert_eq!(check_target_state(&target), BinaryState::Patched);
                let expected = plan_binary(&stock, TargetKind::AgyCli)
                    .unwrap()
                    .data
                    .into_owned();
                assert_eq!(fs::read(&target.path).unwrap(), expected);
                assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
                assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
                assert_eq!(fs::read(&target.path).unwrap(), stock);
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn old_journal_with_partial_x64_baseline_is_never_used_as_stock() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        let stock = two_gate_x64_fixture();
        let mixed = mixed_x64_fixture(&stock, X64GateState::Stock);
        let mut recorded = mixed.clone();
        recorded[569..573].copy_from_slice(CLI_GATE_X64_LONG_FIX);
        fs::write(&target.path, &mixed).unwrap();
        journal::apply(&target.path, Some(&mixed), &recorded, "agy-x64-long-v2").unwrap();
        for action in [patch_target, restore_target] {
            assert!(action(&target).is_err());
            assert_eq!(fs::read(&target.path).unwrap(), recorded);
            assert!(journal::has_record(&target.path));
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn stock_v2_partial_x64_does_not_become_a_new_backup_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        let stock = two_gate_x64_fixture();
        let mut partial = stock.clone();
        partial[521..525].copy_from_slice(CLI_GATE_X64_LONG_FIX);
        fs::write(&target.path, &partial).unwrap();
        assert_eq!(check_target_state(&target), BinaryState::PartiallyPatched);
        assert!(patch_target(&target).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), partial);
        assert!(!journal::has_record(&target.path));
        fs::write(target.path.with_extension("bak"), &stock).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn interrupted_mixed_x64_migration_keeps_stock_backup_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        let stock = two_gate_x64_fixture();
        let mixed = mixed_x64_fixture(&stock, X64GateState::Stock);
        let complete = plan_binary(&stock, TargetKind::AgyCli)
            .unwrap()
            .data
            .into_owned();
        fs::write(&target.path, &stock).unwrap();
        journal::apply(&target.path, Some(&stock), &mixed, "agy-x64-long-v1").unwrap();
        journal::apply_continuing(&target.path, &mixed, &complete, "agy-x64-long-v2").unwrap();
        // Journal advanced to v2 but the old executable survived the write.
        fs::write(&target.path, &mixed).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        assert_eq!(fs::read(&target.path).unwrap(), complete);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[test]
    fn mixed_x64_legacy_backup_rolls_back_every_gate_without_guessing() {
        let stock = two_gate_x64_fixture();
        for second in [
            X64GateState::Stock,
            X64GateState::Legacy,
            X64GateState::Patched,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let target = FoundTarget {
                path: dir.path().join("agy.exe"),
                kind: TargetKind::AgyCli,
                name: "agy".into(),
            };
            let mixed = mixed_x64_fixture(&stock, second);
            fs::write(&target.path, &mixed).unwrap();
            fs::write(target.path.with_extension("bak"), &stock).unwrap();
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
            assert_eq!(fs::read(&target.path).unwrap(), stock);
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::AlreadyStock);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn rollback_after_app_update_keeps_new_stock_and_archives_old_record() {
        for repatch in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let target = FoundTarget {
                path: dir.path().join("agy.exe"),
                kind: TargetKind::AgyCli,
                name: "agy".into(),
            };
            let old = two_gate_x64_fixture();
            fs::write(&target.path, &old).unwrap();
            assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
            let mut updated = old.clone();
            updated[900] = 2;
            fs::write(&target.path, &updated).unwrap();
            if repatch {
                assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
                assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
            } else {
                assert_eq!(restore_target(&target).unwrap(), PatchOutcome::AlreadyStock);
            }
            assert_eq!(fs::read(&target.path).unwrap(), updated);
            assert!(!journal::has_record(&target.path));
            let backup_dir = dir.path().join("agy.exe.ag-backups");
            assert_eq!(
                fs::read(backup_dir.join(format!("{}.bin", journal::digest(&old)))).unwrap(),
                old
            );
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::AlreadyStock);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn rollback_after_unknown_update_preserves_file_record_and_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        let stock = two_gate_x64_fixture();
        fs::write(&target.path, &stock).unwrap();
        patch_target(&target).unwrap();
        let backup_dir = dir.path().join("agy.exe.ag-backups");
        let record = fs::read(backup_dir.join("current.json")).unwrap();
        let updated = pe_fixture(b"unsupported instructions", 0x8664);
        fs::write(&target.path, &updated).unwrap();
        assert!(restore_target(&target).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), updated);
        assert_eq!(fs::read(backup_dir.join("current.json")).unwrap(), record);
        assert_eq!(
            fs::read(backup_dir.join(format!("{}.bin", journal::digest(&stock)))).unwrap(),
            stock
        );
    }

    const ARM64_CORE: &[u8] = b"\x03\x20\x40\x39\xa3\x01\x00\x36\xe3\x13\x48\xa9\x03\x10\x06\xa9";
    /// Antigravity 2.40 language server: the same gate with the flag in
    /// W4 and the result struct in X3.
    const ARM64_CORE_V2: &[u8] =
        b"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x17\x4a\xa9\x64\x14\x06\xa9";
    const ARM64_CORE_V2_FIX: &[u8] = b"\x24\x00\x80\x52\x64\x20\x00\x39";
    const ARM64_LOGIN: &[u8] =
        b"\x01\x03\x00\xb5\x60\x02\x00\xb4\x02\x20\x40\x39\x22\x02\x00\x37\xf4\xff\xff\x97";
    const ARM64_LOGIN_OFFSET: usize = 64;

    fn arm64_cli_fixture(core: &[u8]) -> Vec<u8> {
        let mut code = vec![0u8; 192];
        code[..core.len()].copy_from_slice(core);
        code[ARM64_LOGIN_OFFSET..ARM64_LOGIN_OFFSET + ARM64_LOGIN.len()]
            .copy_from_slice(ARM64_LOGIN);
        macho_fixture(&code, 0x0100000c)
    }

    #[test]
    fn counting_matches_the_full_plan_without_copying() {
        let manager = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let gate = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        let cases: Vec<(Vec<u8>, TargetKind)> = vec![
            (pe_fixture(manager, 0x8664), TargetKind::LanguageServer),
            (
                pe_fixture(&[gate.as_slice(), manager.as_slice()].concat(), 0x8664),
                TargetKind::AgyCli,
            ),
            (macho_fixture(gate, 0x01000007), TargetKind::AgyCli),
            (arm64_cli_fixture(ARM64_CORE), TargetKind::AgyCli),
            (
                pe_fixture(b"\x90\x90\x90\x90", 0x8664),
                TargetKind::LanguageServer,
            ),
            (
                b"x.resetIsTierGCPTos(), this.isGoogleInternal".to_vec(),
                TargetKind::IdeMainJs,
            ),
        ];
        for (stock, kind) in cases {
            let full = plan_mode(&stock, kind, Mode::Apply);
            let counted = plan_mode(&stock, kind, Mode::Count);
            match (&full, &counted) {
                (Ok(full), Ok(counted)) => {
                    assert_eq!(
                        (full.changes, full.existing),
                        (counted.changes, counted.existing)
                    );
                    assert!(matches!(counted.data, Cow::Borrowed(_)));
                    // The patched result counts the same way as well.
                    let patched = full.data.to_vec();
                    let again = plan_mode(&patched, kind, Mode::Apply).unwrap();
                    let again_counted = plan_mode(&patched, kind, Mode::Count).unwrap();
                    assert_eq!(
                        (again.changes, again.existing),
                        (again_counted.changes, again_counted.existing)
                    );
                }
                (Err(full), Err(counted)) => assert_eq!(full, counted),
                _ => panic!("modes disagree for {kind:?}"),
            }
        }
    }

    #[test]
    fn counting_falls_back_when_the_core_edit_touches_the_sign_in_gate() {
        // A sign-in gate match that overlaps the core edit is counted from the
        // patched bytes, exactly as the full plan does.
        let edit = 100;
        let mut bytes = vec![0u8; 256];
        assert!(!core_edit_touches_login(&bytes, &[edit], &[]));
        assert!(core_edit_touches_login(&bytes, &[edit], &[edit + 4]));
        assert!(core_edit_touches_login(&bytes, &[edit], &[edit - 19]));
        assert!(!core_edit_touches_login(&bytes, &[edit], &[edit - 20]));
        assert!(!core_edit_touches_login(&bytes, &[edit], &[edit + 8]));
        bytes[edit..edit + 4].copy_from_slice(b"\x00\x00\x00\x00");
        // An edit near the end of the section only looks at the bytes it has.
        assert!(!core_edit_touches_login(&bytes, &[240], &[]));
    }

    #[test]
    fn macho_arm64_cli_patch_is_exact_and_idempotent() {
        // Exercise both supported instruction gaps and every TBZ immediate prefix.
        for branch in [0x03, 0x23, 0x43, 0x63, 0x83, 0xa3, 0xc3, 0xe3] {
            for gap in [1, 2] {
                let mut code = vec![0x03, 0x20, 0x40, 0x39, branch, 0x0a, 0x00, 0x36];
                for _ in 0..gap {
                    code.extend_from_slice(b"\x1f\x20\x03\xd5"); // NOP
                }
                code.extend_from_slice(b"\x03\x10\x06\xa9");
                let mut original = arm64_cli_fixture(&code);
                // A matching sequence outside __text must remain untouched.
                original[800..800 + code.len()].copy_from_slice(&code);
                original[850..850 + ARM64_LOGIN.len()].copy_from_slice(ARM64_LOGIN);
                let patched = plan_binary(&original, TargetKind::AgyCli).unwrap();
                assert_eq!(patched.profile, "agy-arm64-v2");
                assert_eq!((patched.changes, patched.existing), (2, 0));
                let mut expected = original.clone();
                expected[512..520].copy_from_slice(b"\x23\x00\x80\x52\x03\x20\x00\x39");
                let login = 512 + ARM64_LOGIN_OFFSET + CLI_GATE_ARM64_FIX_AT;
                expected[login..login + 4].copy_from_slice(CLI_GATE_ARM64_FIX);
                assert_eq!(patched.data, expected);
                let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
                assert_eq!((repeated.changes, repeated.existing), (0, 2));
                assert_eq!(repeated.data, patched.data);
            }
        }
    }

    #[test]
    fn macho_arm64_cli_rejects_missing_ambiguous_and_wrong_architecture_gates() {
        let stock = arm64_cli_fixture(ARM64_CORE);
        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        let login = 512 + ARM64_LOGIN_OFFSET;
        for base in [&stock, &patched.data.to_vec()] {
            for (offset, length) in [(512, ARM64_CORE.len()), (login, ARM64_LOGIN.len())] {
                let mut missing = base.clone();
                missing[offset..offset + length].fill(0);
                assert!(plan_binary(&missing, TargetKind::AgyCli).is_err());
            }
            for source in [&stock, &patched.data.to_vec()] {
                for (offset, length, copy) in [
                    (512, ARM64_CORE.len(), 512 + 32),
                    (login, ARM64_LOGIN.len(), login + 32),
                ] {
                    let mut ambiguous = base.clone();
                    ambiguous[copy..copy + length]
                        .copy_from_slice(&source[offset..offset + length]);
                    assert!(plan_binary(&ambiguous, TargetKind::AgyCli).is_err());
                }
            }
        }
        let mut wrong_arch = stock;
        wrong_arch[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
        assert!(plan_binary(&wrong_arch, TargetKind::AgyCli).is_err());
    }

    #[test]
    fn arm64_login_rejects_changed_control_flow_and_unaligned_instructions() {
        let stock = arm64_cli_fixture(ARM64_CORE);
        let login = 512 + ARM64_LOGIN_OFFSET;
        // Alter success/error targets, the called routine, the register or bit.
        for (at, instruction) in [
            (4, 0xb4000280u32), // null and eligible branches differ
            (0, 0xb5000f01),    // error target outside __text
            (0, 0xb5000281),    // error and success paths collapse
            (4, 0xb4fffe00),    // backward null branch
            (16, 0x9400ffff),   // call outside __text
            (12, 0x37080222),   // tests bit 1 instead of eligibility bit 0
            (8, 0x39402003),    // flag loaded into a different register
        ] {
            let mut invalid = stock.clone();
            invalid[login + at..login + at + 4].copy_from_slice(&instruction.to_le_bytes());
            assert!(plan_binary(&invalid, TargetKind::AgyCli).is_err());
        }
        for (at, size) in [(512, ARM64_CORE.len()), (login, ARM64_LOGIN.len())] {
            let mut invalid = stock.clone();
            invalid[at..at + size + 1].fill(0);
            invalid[at + 1..at + size + 1].copy_from_slice(&stock[at..at + size]);
            assert!(plan_binary(&invalid, TargetKind::AgyCli).is_err());
        }
        let mut invalid = stock;
        invalid[136..144].copy_from_slice(&1u64.to_le_bytes()); // section virtual address
        assert!(plan_binary(&invalid, TargetKind::AgyCli).is_err());
    }

    #[test]
    fn arm64_old_patch_is_partial_and_language_server_keeps_its_profile() {
        let stock = arm64_cli_fixture(ARM64_CORE);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap();
        assert_eq!((legacy.changes, legacy.existing), (1, 0));
        assert_eq!(legacy.profile, "agy-arm64-v1");
        let upgrade = plan_binary(&legacy.data, TargetKind::AgyCli).unwrap();
        assert_eq!((upgrade.changes, upgrade.existing), (1, 1));
        assert_eq!(
            state_from_counts(upgrade.changes, upgrade.existing),
            BinaryState::PartiallyPatched
        );
        assert_eq!(
            upgrade.data,
            plan_binary(&stock, TargetKind::AgyCli).unwrap().data
        );
        let core = plan_binary(&stock, TargetKind::LanguageServer).unwrap();
        assert_eq!(core.profile, "core-arm64-v1");
        assert_eq!(core.data, legacy.data);
    }

    #[test]
    fn arm64_language_server_v2_gate_is_matched_by_instruction_shape() {
        let mut code = vec![0u8; 192];
        code[..ARM64_CORE_V2.len()].copy_from_slice(ARM64_CORE_V2);
        let stock = macho_fixture(&code, 0x0100000c);
        let patched = plan_binary(&stock, TargetKind::LanguageServer).unwrap();
        assert_eq!(patched.profile, "core-arm64-v2");
        assert_eq!((patched.changes, patched.existing), (1, 0));
        assert_eq!(&patched.data[512..512 + 8], ARM64_CORE_V2_FIX);
        assert_eq!(&patched.data[512 + 8..512 + 16], &stock[512 + 8..512 + 16]);
        assert_eq!(&patched.data[..512], &stock[..512]);
        let repeated = plan_binary(&patched.data, TargetKind::LanguageServer).unwrap();
        assert_eq!(repeated.profile, "core-arm64-v2");
        assert_eq!((repeated.changes, repeated.existing), (0, 1));
        assert_eq!(repeated.data, patched.data);
        let counted =
            plan_binary_mode(&stock, TargetKind::LanguageServer, false, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (1, 0));
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        assert_eq!(known_profile("core-arm64-v2"), Some("core-arm64-v2"));
        let parsed = object::File::parse(stock.as_slice()).unwrap();
        assert!(!has_any_patched_signature_in(&parsed, &stock));
        let parsed = object::File::parse(patched.data.as_ref()).unwrap();
        assert!(has_any_patched_signature_in(&parsed, &patched.data));
        // The branch must skip the whole result write (16 bytes).
        let mut fallthrough = stock.clone();
        fallthrough[512 + 4..512 + 8].copy_from_slice(&0x3600_0004u32.to_le_bytes());
        assert!(plan_binary(&fallthrough, TargetKind::LanguageServer).is_err());
        // The result write must go through the same base register as the flag.
        let mut wrong_base = stock.clone();
        wrong_base[512 + 12..512 + 16].copy_from_slice(&0xA906_1444u32.to_le_bytes());
        assert!(plan_binary(&wrong_base, TargetKind::LanguageServer).is_err());
        // Only a test of bit 0 (the eligibility flag) qualifies: TBZ W4, #3.
        let mut other_bit = stock.clone();
        other_bit[512 + 4..512 + 8].copy_from_slice(&0x3618_01a4u32.to_le_bytes());
        assert!(plan_binary(&other_bit, TargetKind::LanguageServer).is_err());
        // A second gate is ambiguous and must not be patched.
        let mut duplicate = stock.clone();
        duplicate[512 + 64..512 + 64 + ARM64_CORE_V2.len()].copy_from_slice(ARM64_CORE_V2);
        assert!(plan_binary(&duplicate, TargetKind::LanguageServer).is_err());
    }

    #[test]
    fn arm64_v3_patches_1_5_28_core_login_and_plan_gates() {
        // ARM64_LOGIN at 64 has BL at 80 targeting 32 (80 + (-12)*4 = 32).
        // Place ARM64_PLAN (40 bytes) at 128:
        //   +0  (128): CBNZ X1, +0x38 (184) -> 0xb50001c1
        //   +4  (132): CBZ  X0, +0x30 (180) -> 0xb4000180
        //   +8  (136): LDRB W3, [X0, #8]    -> 0x39402003
        //   +12 (140): TBNZ W3, #0, +0x28 (180) -> 0x37000143
        //   +16 (144): LDR  X26, [SP, #0x170] -> 0xf940bbfa
        //   +20 (148): LDR  X0, [X26]       -> 0xf9400340
        //   +24 (152): BLR  X0              -> 0xd63f0000
        //   +28 (156): TBNZ W0, #0, +0x10 (172) -> 0x37000080
        //   +32 (160): LDR  X0, [SP, #0x80] -> 0xf94043e0
        //   +36 (164): BL   32 (-33*4 = -132) -> 0x97ffffdf
        let plan_insns: [u32; 10] = [
            0xb50001c1, 0xb4000180, 0x39402003, 0x37000143, 0xf940bbfa, 0xf9400340, 0xd63f0000,
            0x37000080, 0xf94043e0, 0x97ffffdf,
        ];
        let mut plan_bytes = Vec::with_capacity(40);
        for insn in plan_insns {
            plan_bytes.extend_from_slice(&insn.to_le_bytes());
        }
        let mut code = vec![0u8; 256];
        code[..ARM64_CORE.len()].copy_from_slice(ARM64_CORE);
        code[ARM64_LOGIN_OFFSET..ARM64_LOGIN_OFFSET + ARM64_LOGIN.len()]
            .copy_from_slice(ARM64_LOGIN);
        let plan_offset = 128usize;
        code[plan_offset..plan_offset + plan_bytes.len()].copy_from_slice(&plan_bytes);
        let stock = macho_fixture(&code, 0x0100000c);

        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        assert_eq!(patched.profile, "agy-arm64-v3");
        assert_eq!((patched.changes, patched.existing), (3, 0));
        assert_eq!(
            &patched.data[512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT
                ..512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT + 4],
            CLI_GATE_ARM64_PLAN_FIX
        );
        let counted = plan_binary_mode(&stock, TargetKind::AgyCli, false, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (3, 0));
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!(repeated.profile, "agy-arm64-v3");
        assert_eq!((repeated.changes, repeated.existing), (0, 3));
        assert_eq!(repeated.data, patched.data);
        // v1 upgrade reaches v3 cleanly.
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap();
        let upgrade = plan_binary(&legacy.data, TargetKind::AgyCli).unwrap();
        assert_eq!(upgrade.profile, "agy-arm64-v3");
        assert_eq!((upgrade.changes, upgrade.existing), (2, 1));
        assert_eq!(upgrade.data, patched.data);
        // Plan gate calling a different BL target than the login gate is rejected.
        let mut wrong_bl = stock.clone();
        wrong_bl[512 + plan_offset + 36..512 + plan_offset + 40]
            .copy_from_slice(&0x97ffffe0u32.to_le_bytes()); // targets 36 instead of 32
        assert!(plan_binary(&wrong_bl, TargetKind::AgyCli).is_err());
        // Linux smart-rollback signature check sees patched ARM64 plan gate.
        let mut plan_only = stock.clone();
        plan_only[512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT
            ..512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT + 4]
            .copy_from_slice(CLI_GATE_ARM64_PLAN_FIX);
        let parsed = object::File::parse(plan_only.as_slice()).unwrap();
        assert!(has_any_patched_signature_in(&parsed, &plan_only));
        assert_eq!(known_profile("agy-arm64-v3"), Some("agy-arm64-v3"));
    }

    #[test]
    fn arm64_v4_patches_1_5_30_shape_matched_core_login_and_plan_gates() {
        // CLI 1.5.30 carries the 2.40 language-server register allocation in
        // its core gate (flag in W4, result in X3); login and plan are as in v3.
        let plan_insns: [u32; 10] = [
            0xb50001c1, 0xb4000180, 0x39402003, 0x37000143, 0xf940bbfa, 0xf9400340, 0xd63f0000,
            0x37000080, 0xf94043e0, 0x97ffffdf,
        ];
        let plan_bytes: Vec<u8> = plan_insns.iter().flat_map(|i| i.to_le_bytes()).collect();
        let mut code = vec![0u8; 256];
        code[..ARM64_CORE_V2.len()].copy_from_slice(ARM64_CORE_V2);
        code[ARM64_LOGIN_OFFSET..ARM64_LOGIN_OFFSET + ARM64_LOGIN.len()]
            .copy_from_slice(ARM64_LOGIN);
        let plan_offset = 128usize;
        code[plan_offset..plan_offset + plan_bytes.len()].copy_from_slice(&plan_bytes);
        let stock = macho_fixture(&code, 0x0100000c);

        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        assert_eq!(patched.profile, "agy-arm64-v4");
        assert_eq!((patched.changes, patched.existing), (3, 0));
        assert_eq!(&patched.data[512..520], ARM64_CORE_V2_FIX);
        assert_eq!(&patched.data[520..528], &stock[520..528]);
        assert_eq!(
            &patched.data[512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT
                ..512 + plan_offset + CLI_GATE_ARM64_PLAN_FIX_AT + 4],
            CLI_GATE_ARM64_PLAN_FIX
        );
        let counted = plan_binary_mode(&stock, TargetKind::AgyCli, false, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (3, 0));
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!(repeated.profile, "agy-arm64-v4");
        assert_eq!((repeated.changes, repeated.existing), (0, 3));
        assert_eq!(repeated.data, patched.data);
        let parsed = object::File::parse(patched.data.as_ref()).unwrap();
        assert!(has_any_patched_signature_in(&parsed, &patched.data));
        assert_eq!(known_profile("agy-arm64-v4"), Some("agy-arm64-v4"));
        // The byte-locked v1 profile never applied to this build.
        assert!(plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).is_err());
        // A missing sign-in gate still makes the build unsupported.
        let mut no_login = code.clone();
        no_login[ARM64_LOGIN_OFFSET..ARM64_LOGIN_OFFSET + ARM64_LOGIN.len()].fill(0);
        assert!(plan_binary(&macho_fixture(&no_login, 0x0100000c), TargetKind::AgyCli).is_err());
        // Two shape-matched core gates are ambiguous and nothing is written.
        let mut duplicate = code.clone();
        duplicate[208..208 + ARM64_CORE_V2.len()].copy_from_slice(ARM64_CORE_V2);
        assert!(plan_binary(&macho_fixture(&duplicate, 0x0100000c), TargetKind::AgyCli).is_err());
        // A byte-locked v1 gate anywhere keeps the v3 profile (no v2 fallback).
        let mut mixed = code.clone();
        mixed[208..208 + ARM64_CORE.len()].copy_from_slice(ARM64_CORE);
        let mixed = macho_fixture(&mixed, 0x0100000c);
        let mixed = plan_binary(&mixed, TargetKind::AgyCli).unwrap();
        assert_eq!(mixed.profile, "agy-arm64-v3");
        assert_eq!(&mixed.data[512..528], &code[..16]);
    }

    #[test]
    #[ignore = "set AGY_CORE_FIXTURE to an extracted Antigravity language_server"]
    fn official_core_fixture_patches_the_current_gate() {
        let path = std::path::PathBuf::from(std::env::var("AGY_CORE_FIXTURE").unwrap());
        let stock = fs::read(&path).unwrap();
        let architecture = object::File::parse(stock.as_slice())
            .unwrap()
            .architecture();
        let patched = plan_binary(&stock, TargetKind::LanguageServer).unwrap();
        let expected = std::env::var("AGY_CORE_EXPECTED_PROFILE").unwrap_or_else(|_| {
            match architecture {
                Architecture::X86_64 => "core-x64-v1",
                _ => "core-arm64-v2",
            }
            .to_string()
        });
        assert_eq!(patched.profile, expected);
        assert_eq!((patched.changes, patched.existing), (1, 0));
        let changed: Vec<usize> = stock
            .iter()
            .zip(patched.data.iter())
            .enumerate()
            .filter(|(_, (left, right))| left != right)
            .map(|(index, _)| index)
            .collect();
        assert!(!changed.is_empty(), "the gate must be rewritten");
        let first = changed[0];
        let fix_len = if architecture == Architecture::X86_64 {
            MGR_GATE_X64_FIX.len()
        } else {
            assert_eq!(first % 4, 0);
            8
        };
        assert!(
            changed.iter().all(|&index| index < first + fix_len),
            "only the gate bytes may change"
        );
        let fix = &patched.data[first..first + fix_len];
        match patched.profile.as_str() {
            "core-x64-v1" => assert_eq!(fix, MGR_GATE_X64_FIX),
            "core-arm64-v1" => assert_eq!(fix, MGR_GATE_ARM64_FIX),
            "core-arm64-v2" => {
                let word = |k: usize| u32::from_le_bytes(fix[k * 4..k * 4 + 4].try_into().unwrap());
                let flag = arm64_mov_one(word(0)).expect("MOV Wt, #1");
                assert!(
                    arm64_strb_flag(word(1), flag).is_some(),
                    "STRB Wt, [Xb, #8]"
                );
            }
            other => panic!("unexpected profile {other}"),
        }
        let repeated = plan_binary(&patched.data, TargetKind::LanguageServer).unwrap();
        assert_eq!((repeated.changes, repeated.existing), (0, 1));
        assert_eq!(repeated.data, patched.data);
        let counted =
            plan_binary_mode(&stock, TargetKind::LanguageServer, false, Mode::Count).unwrap();
        assert_eq!((counted.changes, counted.existing), (1, 0));
        assert!(matches!(counted.data, Cow::Borrowed(_)));
    }

    #[test]
    #[ignore = "set AGY_ARM64_FIXTURE to an extracted official agy binary"]
    fn official_arm64_cli_fixture_patches_login_and_migrates_v1() {
        let path = std::path::PathBuf::from(std::env::var("AGY_ARM64_FIXTURE").unwrap());
        let targets = crate::core::detector::find_targets_in_path(&path);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, TargetKind::AgyCli);
        let stock = fs::read(path).unwrap();
        let patched = plan_binary(&stock, TargetKind::AgyCli).unwrap();
        if let Ok(expected_profile) = std::env::var("AGY_ARM64_EXPECTED_PROFILE") {
            assert_eq!(patched.profile, expected_profile);
        }
        let plan_count = usize::from(matches!(
            patched.profile.as_str(),
            "agy-arm64-v3" | "agy-arm64-v4"
        ));
        // v4 builds (CLI 1.5.30+) have no byte-locked v1 core gate, so the
        // v1 patch could never have been applied to them.
        let has_v1_core = patched.profile != "agy-arm64-v4";
        let total = 2 + plan_count;
        assert_eq!((patched.changes, patched.existing), (total, 0));
        let counted = plan_binary_mode(&stock, TargetKind::AgyCli, false, Mode::Count).unwrap();
        assert_eq!(
            (counted.changes, counted.existing),
            (patched.changes, patched.existing)
        );
        assert!(matches!(counted.data, Cow::Borrowed(_)));
        let mut expected = stock.clone();
        let file = object::File::parse(stock.as_slice()).unwrap();
        for section in file.sections().filter(|s| s.kind() == SectionKind::Text) {
            let (start, size) = section.file_range().unwrap();
            let start = start as usize;
            let bytes = &stock[start..start + size as usize];
            for m in regex_mgr_arm64_orig().find_iter(bytes) {
                let at = start + m.start();
                expected[at..at + MGR_GATE_ARM64_FIX.len()].copy_from_slice(MGR_GATE_ARM64_FIX);
            }
            for m in regex_cli_arm64_orig().find_iter(bytes) {
                let at = start + m.start() + CLI_GATE_ARM64_FIX_AT;
                expected[at..at + CLI_GATE_ARM64_FIX.len()].copy_from_slice(CLI_GATE_ARM64_FIX);
            }
            for m in regex_cli_arm64_plan_orig().find_iter(bytes) {
                let at = start + m.start() + CLI_GATE_ARM64_PLAN_FIX_AT;
                expected[at..at + CLI_GATE_ARM64_PLAN_FIX.len()]
                    .copy_from_slice(CLI_GATE_ARM64_PLAN_FIX);
            }
            if !has_v1_core {
                let gates = arm64_core_gates(bytes, start);
                assert_eq!(gates.len(), 1, "exactly one shape-matched core gate");
                assert!(!gates[0].patched);
                let at = gates[0].offset;
                expected[at..at + 8].copy_from_slice(&gates[0].fix);
            }
        }
        // No other bytes, including nil/error branches and Mach-O metadata, change.
        assert_eq!(patched.data, expected);
        drop(expected);
        let legacy = has_v1_core
            .then(|| plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).unwrap());
        if let Some(legacy) = &legacy {
            assert_eq!((legacy.changes, legacy.existing), (1, 0));
            let upgrade = plan_binary(&legacy.data, TargetKind::AgyCli).unwrap();
            assert_eq!((upgrade.changes, upgrade.existing), (1 + plan_count, 1));
            assert_eq!(upgrade.data, patched.data);
        } else {
            assert!(plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true).is_err());
        }
        let repeated = plan_binary(&patched.data, TargetKind::AgyCli).unwrap();
        assert_eq!((repeated.changes, repeated.existing), (0, total));
        assert_eq!(repeated.profile, patched.profile);
        assert_eq!(repeated.data, patched.data);
        drop(repeated);
        drop(patched);

        // Use disposable official Mach-O files so macOS CI also exercises the
        // actual codesign path and rollback, rather than signing synthetic data.
        let migrations: &[bool] = if has_v1_core {
            &[false, true]
        } else {
            &[false]
        };
        for &migrate in migrations {
            let dir = tempfile::tempdir().unwrap();
            let target = FoundTarget {
                path: dir.path().join("agy"),
                kind: TargetKind::AgyCli,
                name: "agy".into(),
            };
            fs::write(&target.path, &stock).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target.path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            if migrate {
                let legacy = legacy.as_ref().unwrap();
                let signed =
                    prepare_for_write(&target.path, legacy.data.to_vec(), target.kind).unwrap();
                journal::apply(&target.path, Some(&stock), &signed, "agy-arm64-v1").unwrap();
            }
            assert_eq!(
                patch_target(&target).unwrap(),
                PatchOutcome::Changed(if migrate { 1 + plan_count } else { total })
            );
            assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
            assert_eq!(fs::read(&target.path).unwrap(), stock);
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn arm64_target(dir: &Path) -> FoundTarget {
        FoundTarget {
            path: dir.join("agy"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn arm64_cli_upgrade_preserves_original_journal_and_exact_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let target = arm64_target(dir.path());
        let stock = arm64_cli_fixture(ARM64_CORE);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
            .unwrap()
            .data
            .into_owned();
        fs::write(&target.path, &stock).unwrap();
        journal::apply(&target.path, Some(&stock), &legacy, "agy-arm64-v1").unwrap();
        assert_eq!(check_target_state(&target), BinaryState::PartiallyPatched);
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        assert_eq!(check_target_state(&target), BinaryState::Patched);
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::AlreadyStock);
        assert!(!journal::has_record(&target.path));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn arm64_cli_upgrade_without_journal_requires_exact_legacy_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = arm64_target(dir.path());
        let stock = arm64_cli_fixture(ARM64_CORE);
        let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
            .unwrap()
            .data
            .into_owned();
        fs::write(&target.path, &legacy).unwrap();
        for backup in [None, Some(b"unrelated".as_slice())] {
            if let Some(bytes) = backup {
                fs::write(target.path.with_extension("bak"), bytes).unwrap();
            }
            assert!(patch_target(&target)
                .unwrap_err()
                .contains("точный исходный backup"));
            assert_eq!(fs::read(&target.path).unwrap(), legacy);
            assert!(!journal::has_record(&target.path));
        }
        fs::write(target.path.with_extension("bak"), &stock).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), stock);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn arm64_cli_upgrade_refuses_corrupt_backup_journal_or_user_changes() {
        for failure in ["backup", "journal", "user-edit"] {
            let dir = tempfile::tempdir().unwrap();
            let target = arm64_target(dir.path());
            let stock = arm64_cli_fixture(ARM64_CORE);
            let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
                .unwrap()
                .data
                .into_owned();
            fs::write(&target.path, &stock).unwrap();
            journal::apply(&target.path, Some(&stock), &legacy, "agy-arm64-v1").unwrap();
            let backup_dir = dir.path().join("agy.ag-backups");
            match failure {
                "backup" => fs::write(
                    backup_dir.join(format!("{}.bin", journal::digest(&stock))),
                    b"corrupt",
                )
                .unwrap(),
                "journal" => fs::write(backup_dir.join("current.json"), b"corrupt").unwrap(),
                _ => {
                    let mut edited = legacy;
                    edited[900] = 1;
                    fs::write(&target.path, edited).unwrap();
                }
            }
            let before = fs::read(&target.path).unwrap();
            let record = fs::read(backup_dir.join("current.json")).unwrap();
            assert!(patch_target(&target).is_err(), "{failure}");
            assert_eq!(fs::read(&target.path).unwrap(), before);
            assert_eq!(fs::read(backup_dir.join("current.json")).unwrap(), record);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn arm64_cli_upgrade_recovers_interrupted_write_and_new_upstream_baseline() {
        for interrupted in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let target = arm64_target(dir.path());
            let stock = arm64_cli_fixture(ARM64_CORE);
            let legacy = plan_binary_with_cli_profile(&stock, TargetKind::AgyCli, true)
                .unwrap()
                .data
                .into_owned();
            fs::write(&target.path, &stock).unwrap();
            journal::apply(&target.path, Some(&stock), &legacy, "agy-arm64-v1").unwrap();
            let mut baseline = stock;
            if interrupted {
                let complete = plan_binary(&legacy, TargetKind::AgyCli)
                    .unwrap()
                    .data
                    .into_owned();
                journal::apply_continuing(&target.path, &legacy, &complete, "agy-arm64-v2")
                    .unwrap();
                // Journal was committed, but the executable replacement did not finish.
                fs::write(&target.path, &legacy).unwrap();
            } else {
                // An upstream replacement with unpatched gates starts a new backup baseline.
                baseline[900] = 1;
                fs::write(&target.path, &baseline).unwrap();
            }
            assert_eq!(
                patch_target(&target).unwrap(),
                PatchOutcome::Changed(if interrupted { 1 } else { 2 })
            );
            assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
            assert_eq!(fs::read(&target.path).unwrap(), baseline);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn unsupported_arm64_cli_never_changes_executable_or_creates_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = arm64_target(dir.path());
        let mut stock = arm64_cli_fixture(ARM64_CORE);
        stock[512 + ARM64_LOGIN_OFFSET..512 + ARM64_LOGIN_OFFSET + ARM64_LOGIN.len()].fill(0);
        fs::write(&target.path, &stock).unwrap();
        assert!(patch_target(&target).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), stock);
        assert!(!dir.path().join("agy.ag-backups").exists());
    }

    fn pe_fixture(code: &[u8], machine: u16) -> Vec<u8> {
        let mut data = vec![0u8; 1536];
        data[..2].copy_from_slice(b"MZ");
        data[60..64].copy_from_slice(&128u32.to_le_bytes());
        data[128..132].copy_from_slice(b"PE\0\0");
        for (offset, value) in [
            (132, machine),
            (134, 2),
            (148, 240),
            (150, 0x22),
            (152, 0x20b),
            (220, 3),
        ] {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (156, 512u32),
            (168, 0x1000),
            (172, 0x1000),
            (184, 0x1000),
            (188, 512),
            (208, 0x3000),
            (212, 512),
            (260, 16),
        ] {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (section, name, raw, address, flags) in [
            (392, b".text\0\0\0", 512u32, 0x1000u32, 0x60000020u32),
            (432, b".rdata\0\0", 1024, 0x2000, 0x40000040),
        ] {
            data[section..section + 8].copy_from_slice(name);
            for (offset, value) in [(8, 512), (12, address), (16, 512), (20, raw), (36, flags)] {
                data[section + offset..section + offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            data[raw as usize..raw as usize + code.len()].copy_from_slice(code);
        }
        data
    }
    #[test]
    fn x64_language_server_gate_with_wide_stack_displacement_is_patched() {
        // App 2.40 (Windows, Linux and macOS x64) loads the result from
        // [rsp+0x90], which needs a 32-bit displacement.
        let code = b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x60";
        let stock = pe_fixture(code, 0x8664);
        let patched = plan_binary(&stock, TargetKind::LanguageServer).unwrap();
        assert_eq!(patched.profile, "core-x64-v1");
        assert_eq!((patched.changes, patched.existing), (1, 0));
        assert_eq!(&patched.data[512..518], MGR_GATE_X64_FIX);
        assert_eq!(&patched.data[518..512 + code.len()], &code[6..]);
        let repeated = plan_binary(&patched.data, TargetKind::LanguageServer).unwrap();
        assert_eq!((repeated.changes, repeated.existing), (0, 1));
        assert_eq!(repeated.data, patched.data);
        let parsed = object::File::parse(stock.as_slice()).unwrap();
        assert!(!has_any_patched_signature_in(&parsed, &stock));
        let parsed = object::File::parse(patched.data.as_ref()).unwrap();
        assert!(has_any_patched_signature_in(&parsed, &patched.data));
        // A 32-bit displacement is accepted only with an [rsp+disp32] SIB load.
        let mut not_stack = *code;
        not_stack[8] = 0x90; // mov rdx, [rax+disp32]
        assert!(plan_binary(&pe_fixture(&not_stack, 0x8664), TargetKind::LanguageServer).is_err());
        // Old 8-bit and new 32-bit forms in one file are still ambiguous.
        let old = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let both = pe_fixture(&[code.as_slice(), old.as_slice()].concat(), 0x8664);
        assert!(plan_binary(&both, TargetKind::LanguageServer).is_err());
    }

    #[test]
    fn pe_architecture_code_sections_and_exact_rollback() {
        let code = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let original = pe_fixture(code, 0x8664);
        let p = plan_binary(&original, TargetKind::LanguageServer).unwrap();
        assert_eq!((p.changes, p.existing), (1, 0));
        assert_eq!(&p.data[1024..], &original[1024..]); // Identical marker in data is untouched.
        assert!(plan_binary(&pe_fixture(code, 0xaa64), TargetKind::LanguageServer).is_err());
        assert!(plan_binary(
            &pe_fixture(&[code.as_slice(), code.as_slice()].concat(), 0x8664),
            TargetKind::LanguageServer
        )
        .is_err());
        // Synthetic PE can be used for planner tests on every platform. A JS
        // target exercises filesystem transactions without invoking macOS signing.
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("main.js"),
            kind: TargetKind::IdeMainJs,
            name: "fixture".into(),
        };
        let original = b"x.resetIsTierGCPTos(),x.isGoogleInternal;";
        fs::write(&target.path, original).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(1));
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::AlreadyPatched);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::Restored);
        assert_eq!(fs::read(&target.path).unwrap(), original);
        assert_eq!(restore_target(&target).unwrap(), PatchOutcome::AlreadyStock);
    }
    #[test]
    fn binary_wildcards_match_linefeed_but_ambiguous_gates_are_rejected() {
        let bytes = b"\x48\x85\xc0\x0f\x84\x0a\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x00\x00\x00\x00";
        assert!(regex_cli_x64_long_orig().is_match(bytes));
        let mut duplicate: Cow<[u8]> = Cow::Owned([bytes.as_slice(), bytes.as_slice()].concat());
        let whole = 0..duplicate.len();
        assert!(apply_pattern(
            &mut duplicate,
            whole.clone(),
            regex_cli_x64_long_orig(),
            regex_cli_x64_long_patched(),
            CLI_GATE_X64_LONG_FIX,
            CLI_GATE_X64_LONG_FIX_AT,
            1
        )
        .is_err());
        let (changes, existing) = apply_pattern(
            &mut duplicate,
            whole,
            regex_cli_x64_long_orig(),
            regex_cli_x64_long_patched(),
            CLI_GATE_X64_LONG_FIX,
            CLI_GATE_X64_LONG_FIX_AT,
            2,
        )
        .unwrap();
        assert_eq!((changes, existing), (2, 0));
        assert_eq!(&duplicate[9..13], b"\x90\x90\x90\x90");
        assert_eq!(&duplicate[19 + 9..19 + 13], b"\x90\x90\x90\x90");
    }
    #[test]
    fn partial_js_is_completed_and_unrelated_text_is_unsupported() {
        let p = plan_js(b"x.resetIsTierGCPTos(),true; y.resetIsTierGCPTos(),y.isGoogleInternal")
            .unwrap();
        assert_eq!(
            state_from_counts(p.changes, p.existing),
            BinaryState::PartiallyPatched
        );
        let next = plan_js(&p.data).unwrap();
        assert_eq!((next.changes, next.existing), (0, 2));
        assert_eq!(plan_js(b"object.isGoogleInternal").unwrap().changes, 0);
    }
    #[test]
    fn raw_bytes_and_generic_cli_gate_do_not_authorize_a_binary_patch() {
        assert!(plan_binary(
            b"\x48\x85\xc0\x74\x0a\x48\x8b ineligible",
            TargetKind::AgyCli
        )
        .is_err());
    }

    #[test]
    fn read_only_checks_borrow_the_input_and_defer_the_digest() {
        let code = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let stock = pe_fixture(code, 0x8664);
        let patched = plan_binary(&stock, TargetKind::LanguageServer).unwrap();
        assert!(matches!(patched.data, Cow::Owned(_)));
        let again = plan_binary(&patched.data, TargetKind::LanguageServer).unwrap();
        assert_eq!((again.changes, again.existing), (0, 1));
        assert!(matches!(again.data, Cow::Borrowed(_)));

        let unsupported = pe_fixture(b"\x90\x90\x90\x90", 0x8664);
        let error = plan_binary(&unsupported, TargetKind::LanguageServer)
            .err()
            .unwrap();
        assert!(error.contains(DIGEST_PLACEHOLDER));
        let digest = journal::digest(&unsupported);
        assert!(with_digest(error, &unsupported).ends_with(&digest));

        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("language_server.exe"),
            kind: TargetKind::LanguageServer,
            name: "language_server".into(),
        };
        fs::write(&target.path, &unsupported).unwrap();
        let reported = patch_target(&target).unwrap_err();
        assert!(reported.ends_with(&digest), "{reported}");
        assert_eq!(fs::read(&target.path).unwrap(), unsupported);
    }

    #[test]
    fn cached_state_follows_a_replaced_file() {
        fn stamp(path: &Path, seconds: u64) {
            let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
        let code = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let stock = pe_fixture(code, 0x8664);
        let patched = plan_binary(&stock, TargetKind::LanguageServer)
            .unwrap()
            .data
            .into_owned();
        assert_eq!(stock.len(), patched.len());
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("language_server.exe"),
            kind: TargetKind::LanguageServer,
            name: "language_server".into(),
        };
        fs::write(&target.path, &stock).unwrap();
        stamp(&target.path, 1_700_000_000);
        assert_eq!(check_target_state(&target), BinaryState::Stock);
        assert_eq!(check_target_state(&target), BinaryState::Stock);
        fs::write(&target.path, &patched).unwrap();
        stamp(&target.path, 1_700_000_001);
        assert_eq!(check_target_state(&target), BinaryState::Patched);

        // A failed read is not remembered for the unchanged file.
        let missing = FoundTarget {
            path: dir.path().join("absent.exe"),
            kind: TargetKind::LanguageServer,
            name: "absent".into(),
        };
        assert_eq!(check_target_state(&missing), BinaryState::Unknown);
        assert!(STATES
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|cache| !cache.contains_key(&(missing.path.clone(), missing.kind))));
    }

    #[cfg(windows)]
    #[test]
    fn a_briefly_locked_file_is_read_again_on_the_next_refresh() {
        use std::os::windows::fs::OpenOptionsExt;
        let code = b"\x80\x78\x08\x00\x74\x0a\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("language_server.exe"),
            kind: TargetKind::LanguageServer,
            name: "language_server".into(),
        };
        fs::write(&target.path, pe_fixture(code, 0x8664)).unwrap();
        // Share mode 0 denies other readers, like an exclusive updater lock.
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target.path)
            .unwrap();
        assert_eq!(check_target_state(&target), BinaryState::Unknown);
        drop(lock);
        assert_eq!(check_target_state(&target), BinaryState::Stock);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn rollback_retires_journal_for_verified_vendor_stock_update_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let target = FoundTarget {
            path: dir.path().join("agy.exe"),
            kind: TargetKind::AgyCli,
            name: "agy".into(),
        };
        let stock = two_gate_x64_fixture();
        fs::write(&target.path, &stock).unwrap();
        assert_eq!(patch_target(&target).unwrap(), PatchOutcome::Changed(2));
        let backup_dir = dir.path().join("agy.exe.ag-backups");
        let record_bytes = fs::read(backup_dir.join("current.json")).unwrap();
        let updated = pe_fixture(b"newer vendor stock binary", 0x8664);
        fs::write(&target.path, &updated).unwrap();

        // Unverified binary is still refused and leaves active record intact.
        assert!(restore_target_locked_with(&target, |_, _, _| false).is_err());
        assert!(journal::has_record(&target.path));
        assert_eq!(fs::read(&target.path).unwrap(), updated);

        // Verified vendor stock binary retires the stale journal and preserves backup.
        assert_eq!(
            restore_target_locked_with(&target, |_, _, _| true).unwrap(),
            PatchOutcome::SupersededByUpdate
        );
        assert!(!journal::has_record(&target.path));
        assert_eq!(fs::read(&target.path).unwrap(), updated);
        assert_eq!(
            fs::read(backup_dir.join(format!("{}.bin", journal::digest(&stock)))).unwrap(),
            stock
        );
        assert_eq!(
            fs::read(backup_dir.join(format!("{}.record.json", journal::digest(&record_bytes))))
                .unwrap(),
            record_bytes
        );

        // Repeating rollback on the already-retired vendor stock binary succeeds cleanly.
        assert_eq!(
            restore_target_locked_with(&target, |_, _, _| true).unwrap(),
            PatchOutcome::AlreadyStock
        );
    }

    #[test]
    fn vendor_stock_authenticity_parsers_validate_google_signatures() {
        // Windows Authenticode CN parser
        assert!(subject_has_google_llc_cn(
            "CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US"
        ));
        assert!(subject_has_google_llc_cn(
            "O=\"Google, Inc.\", CN=\"Google LLC\", C=US"
        ));
        assert!(!subject_has_google_llc_cn("CN=Evil Google LLC, O=Evil"));
        assert!(!subject_has_google_llc_cn("CN=Other, O=Google LLC"));
        assert!(!subject_has_google_llc_cn(""));

        // Windows PE Certificate Table pre-check
        let unsigned = pe_fixture(b"\x90\x90", 0x8664);
        assert!(!pe_has_authenticode_table(&unsigned));
        let mut signed = unsigned.clone();
        // Set NumberOfRvaAndSizes = 16 at opt_offset (152) + 108 = 260
        signed[260..264].copy_from_slice(&16u32.to_le_bytes());
        // Set Security Directory (offset, size) at opt_offset (152) + 144 = 296
        let cert_offset = signed.len() as u32;
        signed[296..300].copy_from_slice(&cert_offset.to_le_bytes());
        signed[300..304].copy_from_slice(&16u32.to_le_bytes());
        signed.extend_from_slice(&[0xaa; 16]);
        assert!(pe_has_authenticode_table(&signed));

        // macOS codesign TeamIdentifier check
        assert!(codesign_output_has_google_team_id(
            "Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)\nTeamIdentifier=EQHXZ8M8AV\n",
            ""
        ));
        assert!(!codesign_output_has_google_team_id(
            "Signature=adhoc\nTeamIdentifier=not set\n",
            ""
        ));
        assert!(!codesign_output_has_google_team_id(
            "TeamIdentifier=FAKEEQHXZ8M8AV\n",
            ""
        ));
    }

    fn elf_go_fixture(text: &[u8], build_tag: &[u8], extra_pad: usize) -> Vec<u8> {
        let mut data = vec![0u8; 1024 + extra_pad];
        // ELF64 little-endian header (64 bytes)
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // ELFDATA2LSB
        data[6] = 1; // EV_CURRENT
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        data[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        data[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff = 64
        data[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        data[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        data[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum = 4 (null, .shstrtab, .text, .go.buildinfo)
        data[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1

        // Section string table at offset 384 (length 32)
        let shstrtab = b"\0.shstrtab\0.text\0.go.buildinfo\0";
        data[384..384 + shstrtab.len()].copy_from_slice(shstrtab);

        // Section 1: .shstrtab (at 64 + 64 = 128)
        let s1 = 128;
        data[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name
        data[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        data[s1 + 24..s1 + 32].copy_from_slice(&384u64.to_le_bytes()); // sh_offset
        data[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        // Section 2: .text (at 64 + 128 = 192), file offset 512, size 256
        let s2 = 192;
        data[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes()); // ".text"
        data[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        data[s2 + 8..s2 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
        data[s2 + 24..s2 + 32].copy_from_slice(&512u64.to_le_bytes());
        data[s2 + 32..s2 + 40].copy_from_slice(&256u64.to_le_bytes());
        data[512..512 + text.len()].copy_from_slice(text);

        // Section 3: .go.buildinfo (at 64 + 192 = 256), file offset 768, size 128
        let s3 = 256;
        data[s3..s3 + 4].copy_from_slice(&17u32.to_le_bytes()); // ".go.buildinfo"
        data[s3 + 4..s3 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        data[s3 + 8..s3 + 16].copy_from_slice(&3u64.to_le_bytes()); // SHF_WRITE | SHF_ALLOC
        data[s3 + 24..s3 + 32].copy_from_slice(&768u64.to_le_bytes());
        data[s3 + 32..s3 + 40].copy_from_slice(&128u64.to_le_bytes());
        data[768..782].copy_from_slice(b"\xff Go buildinf:");
        data[782] = 8;
        data[783] = 2;
        data[800..800 + build_tag.len()].copy_from_slice(build_tag);
        data
    }

    #[test]
    fn linux_stock_update_verification_accepts_clean_new_go_elf_and_rejects_tampered() {
        let orig = elf_go_fixture(b"\x90\x90\x90\x90", b"go1.23.0", 0);
        let new_stock = elf_go_fixture(b"\x90\x90\x90\x90", b"go1.24.0", 64);
        assert!(linux_is_verified_stock_update(&new_stock, &orig));

        // Same size + same Go buildinfo with unknown in-place edit is NOT verified stock.
        let tampered_same = elf_go_fixture(b"\xcc\xcc\xcc\xcc", b"go1.23.0", 0);
        assert!(!linux_is_verified_stock_update(&tampered_same, &orig));

        // Binary containing a known patched opcode signature is rejected even with new buildinfo.
        let patched_mgr = b"\xc6\x40\x08\x01\x90\x90\x48\x8b\x44\x24\x20\x48\x89\x44\x60";
        let still_patched = elf_go_fixture(patched_mgr, b"go1.24.0", 64);
        assert!(!linux_is_verified_stock_update(&still_patched, &orig));

        // Non-ELF binary is rejected.
        let non_elf = pe_fixture(b"other", 0x8664);
        assert!(!linux_is_verified_stock_update(&non_elf, &orig));

        // Retired record presence check works for archived rollback records.
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("agy");
        assert!(!linux_has_retired_record(&bin));
        let backup_dir = dir.path().join("agy.ag-backups");
        fs::create_dir_all(&backup_dir).unwrap();
        assert!(!linux_has_retired_record(&bin));
        fs::write(backup_dir.join("abc123.record.json"), b"{}").unwrap();
        assert!(linux_has_retired_record(&bin));
    }

    #[test]
    fn vscode_extension_js_without_anchors_is_not_applicable_while_main_js_errors() {
        let dir = tempfile::tempdir().unwrap();
        let ext = FoundTarget {
            path: dir.path().join("extension.js"),
            kind: TargetKind::IdeMainJs,
            name: "main.js (IDE)".into(),
        };
        let unrelated_js = b"exports.activate = function() { return 42; };";
        fs::write(&ext.path, unrelated_js).unwrap();
        assert_eq!(patch_target(&ext).unwrap(), PatchOutcome::NotApplicable);
        assert_eq!(fs::read(&ext.path).unwrap(), unrelated_js);
        assert!(!journal::has_record(&ext.path));

        // If extension.js DOES contain one of the anchors without matching, still report error.
        fs::write(&ext.path, b"function f(){ resetIsTierGCPTos(); other(); }").unwrap();
        assert!(patch_target(&ext).is_err());

        // Antigravity IDE main.js without anchors still reports unsupported version error.
        let main = FoundTarget {
            path: dir.path().join("main.js"),
            kind: TargetKind::IdeMainJs,
            name: "main.js (IDE)".into(),
        };
        fs::write(&main.path, unrelated_js).unwrap();
        assert!(patch_target(&main).is_err());
    }

    #[test]
    fn target_inspection_reports_js_anchor_flags_read_only() {
        let neither = inspect_data(b"console.log('hi')", TargetKind::IdeMainJs);
        assert_eq!(neither.has_reset_tier_anchor, Some(false));
        assert_eq!(neither.has_google_internal_anchor, Some(false));

        let reset_only = inspect_data(b"a.resetIsTierGCPTos()", TargetKind::IdeMainJs);
        assert_eq!(reset_only.has_reset_tier_anchor, Some(true));
        assert_eq!(reset_only.has_google_internal_anchor, Some(false));

        let both = inspect_data(
            b"x.resetIsTierGCPTos(),x.isGoogleInternal",
            TargetKind::IdeMainJs,
        );
        assert_eq!(both.state, BinaryState::Stock);
        assert_eq!(both.has_reset_tier_anchor, Some(true));
        assert_eq!(both.has_google_internal_anchor, Some(true));

        let invalid_utf8 = inspect_data(b"\xff\xfe", TargetKind::IdeMainJs);
        assert_eq!(invalid_utf8.has_reset_tier_anchor, None);
        assert_eq!(invalid_utf8.has_google_internal_anchor, None);

        let binary = inspect_data(&pe_fixture(b"\x90", 0x8664), TargetKind::AgyCli);
        assert_eq!(binary.has_reset_tier_anchor, None);
        assert_eq!(binary.has_google_internal_anchor, None);
    }

    #[test]
    fn duplicate_cli_warning_detects_shadowed_copies_across_targets_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("std_agy.exe");
        let b = dir.path().join("path_agy.exe");
        fs::write(&a, b"one").unwrap();
        fs::write(&b, b"two").unwrap();
        let target_a = FoundTarget {
            path: a.clone(),
            kind: TargetKind::AgyCli,
            name: "agy.exe".into(),
        };

        assert!(duplicate_cli_paths_with(
            std::slice::from_ref(&target_a),
            std::slice::from_ref(&a)
        )
        .is_empty());
        assert!(format_duplicate_cli_warning(std::slice::from_ref(&a)).is_none());

        let dupes = duplicate_cli_paths_with(&[target_a], std::slice::from_ref(&b));
        assert_eq!(dupes.len(), 2);
        let warning = format_duplicate_cli_warning(&dupes).unwrap();
        assert!(warning.contains("2"), "{warning}");
        assert!(warning.contains("std_agy.exe"), "{warning}");
        assert!(warning.contains("path_agy.exe"), "{warning}");
    }
}
