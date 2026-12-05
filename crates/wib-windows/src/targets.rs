//! Windows 接口清单；直接枚举链路层接口，不依赖 IP 地址或路由。
use std::{collections::HashSet, fmt::Write, io, ptr};
use wib_core::directed::json_name;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetInterface {
    pub name: String,
    pub uuid: String,
    pub offline: bool,
}
use crate::sys::{FreeMibTable, GetIfTable2, Guid, IfRow, IfTable};

impl Guid {
    fn uuid(&self) -> String {
        let tail = u64::from_be_bytes(self.3);
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            self.0,
            self.1,
            self.2,
            tail >> 48,
            tail & 0xffff_ffff_ffff
        )
    }
}

struct OwnedTable(ptr::NonNull<IfTable>);
impl Drop for OwnedTable {
    fn drop(&mut self) {
        // SAFETY: 本对象独占 GetIfTable2 的成功结果。
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

/// 返回当前已注册的全部非回环接口，运行中的接口优先。
pub fn list_targets() -> io::Result<Vec<TargetInterface>> {
    let mut raw = ptr::null_mut();
    // SAFETY: raw 是有效的输出参数，成功时由调用方释放接口表。
    let status = unsafe { GetIfTable2(&mut raw) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let table = OwnedTable(ptr::NonNull::new(raw).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "GetIfTable2 returned a null table",
        )
    })?);
    // SAFETY: Windows 分配的表包含 count 个连续行，table 保持其存活。
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*raw).rows).cast::<IfRow>(),
            (*raw).count as usize,
        )
    };
    let targets = collect_targets(rows);
    drop(table);
    Ok(targets)
}

fn collect_targets(rows: &[IfRow]) -> Vec<TargetInterface> {
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: u32 = 1;
    let mut targets: Vec<_> = rows
        .iter()
        // MIB_IF_ROW2.InterfaceAndOperStatusFlags.FilterInterface (bit 1):
        // NDIS 过滤层并非用户可独立选择的转发网卡。
        .filter(|row| row.kind != IF_TYPE_SOFTWARE_LOOPBACK && row.flags & 0x02 == 0)
        .map(|row| {
            let end = row
                .alias
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(row.alias.len());
            (
                row.oper_status != IF_OPER_STATUS_UP,
                String::from_utf16_lossy(&row.alias[..end]),
                row.guid.uuid(),
            )
        })
        .collect();
    targets.sort_unstable();
    let mut seen = HashSet::new();
    targets
        .into_iter()
        .filter(|(_, _, uuid)| seen.insert(uuid.clone()))
        .map(|(offline, name, uuid)| TargetInterface {
            name,
            uuid,
            offline,
        })
        .collect()
}

/// 将同一接口清单编码为仅含 name 和 uuid 的 JSON 数组。
pub fn list_targets_json() -> io::Result<String> {
    Ok(targets_json(&list_targets()?))
}

fn targets_json(targets: &[TargetInterface]) -> String {
    let mut json = String::from("[");
    for (index, target) in targets.iter().enumerate() {
        if index != 0 {
            json.push(',');
        }
        write!(
            json,
            r#"{{"name":{},"uuid":{}}}"#,
            json_name(&target.name),
            json_name(&target.uuid)
        )
        .unwrap();
    }
    json.push(']');
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, id: u32, status: u32, kind: u32) -> IfRow {
        // SAFETY: IfRow 中所有字段均为允许全零的整数或整数数组。
        let mut row: IfRow = unsafe { std::mem::zeroed() };
        for (slot, ch) in row.alias.iter_mut().zip(name.encode_utf16()) {
            *slot = ch;
        }
        row.guid = Guid(id, 0x5678, 0x9abc, [0xde, 0xf0, 1, 2, 3, 4, 5, 6]);
        row.oper_status = status;
        row.kind = kind;
        row
    }

    #[test]
    fn sorts_online_first_keeps_offline_and_deduplicates_by_guid() {
        let mut filter = row("NDIS filter", 6, 1, 6);
        filter.flags = 0x02;
        let rows = [
            filter,
            row("b", 3, 1, 6),
            row("a", 4, 2, 6),
            row("loop", 5, 1, 24),
            row("z", 2, 2, 6),
            row("b", 2, 1, 6),
            row("a", 1, 1, 6),
        ];
        let targets = collect_targets(&rows);
        let ids: Vec<_> = targets
            .iter()
            .map(|t| (t.name.as_str(), &t.uuid[..8]))
            .collect();
        assert_eq!(
            ids,
            [
                ("a", "00000001"),
                ("b", "00000002"),
                ("b", "00000003"),
                ("a", "00000004")
            ]
        );
        assert_eq!(
            targets.iter().map(|t| t.offline).collect::<Vec<_>>(),
            [false, false, false, true]
        );
        assert_eq!(targets[0].uuid, "00000001-5678-9abc-def0-010203040506");
    }

    #[test]
    fn system_snapshot_uses_windows_sdk_layout() -> io::Result<()> {
        assert_eq!(size_of::<IfRow>(), 1352);
        assert_eq!(std::mem::offset_of!(IfTable, rows), 8);
        for target in list_targets()? {
            assert!(!target.name.is_empty());
            assert_eq!(target.uuid.len(), 36);
        }
        Ok(())
    }

    #[test]
    fn empty_and_escaped_json() {
        assert_eq!(targets_json(&collect_targets(&[])), "[]");
        let targets = collect_targets(&[row("网\"\\\n", 1, 2, 6)]);
        assert_eq!(
            targets_json(&targets),
            r#"[{"name":"网\"\\\n","uuid":"00000001-5678-9abc-def0-010203040506"}]"#
        );
    }
}
