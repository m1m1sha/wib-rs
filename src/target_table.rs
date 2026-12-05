use std::io::{self, Write};
use wib::win32::TargetInterface;

pub(super) fn write_targets<W: Write>(
    mut writer: W,
    targets: &[TargetInterface],
) -> io::Result<()> {
    const STATUS_HEADER: &str = "online";
    let width = STATUS_HEADER.len();
    writeln!(writer, "{:<36}  {STATUS_HEADER}  name", "GUID")?;
    // list_targets 已按在线状态排序；保留原顺序，避免重复排序。
    for target in targets {
        let name = target.name.replace(char::is_control, " ");
        let online = if target.offline { 'n' } else { 'y' };
        writeln!(writer, "{:<36}  {online:<width$}  {name}", target.uuid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID: &str = "12345678-1234-5678-9abc-def012345678";

    fn target(name: &str, offline: bool) -> TargetInterface {
        TargetInterface {
            name: name.into(),
            uuid: GUID.into(),
            offline,
        }
    }

    fn render(targets: &[TargetInterface]) -> String {
        let mut out = Vec::new();
        write_targets(&mut out, targets).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn long_names_preserve_columns_and_order() {
        let long = "无线-Adapter📶".repeat(40);
        let text = render(&[target(&long, false), target("LAN", true)]);
        let mut lines = text.lines();
        let header = lines.next().unwrap();
        let status = header.find("online").unwrap();
        let name = header.find("name").unwrap();
        for (flag, alias) in [("y", long.as_str()), ("n", "LAN")] {
            let row = lines.next().unwrap();
            assert_eq!(row[..status].trim_end(), GUID);
            assert_eq!(row[status..name].trim_end(), flag);
            assert_eq!(&row[name..], alias);
        }
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn control_characters_do_not_escape_the_name_cell() {
        let text = render(&[target("a\tb\nc\rd\x1be\u{85}f", false)]);
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with("a b c d e f\n"));
    }

    #[test]
    fn empty_table_only_prints_header() {
        assert_eq!(render(&[]), format!("{:<36}  online  name\n", "GUID"));
    }
}
