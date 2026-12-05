//! 控制台的纯参数解析；不枚举接口，也不启动转发器。
use std::{ffi::OsString, fmt};

pub(super) const GLOBAL_HELP: &str = r#"usage: wib.exe <命令> [参数]
       wib.exe --help | --version

在 Windows 网卡之间转发 IPv4 UDP 广播。

命令（必选，除非单独使用全局选项）：
  run [网卡名 ...]  启动转发；默认向所有符合条件的网卡转发。
  list-targets      列出网卡及其状态，不启动转发。

全局选项（可选）：
  -h, --help        显示本帮助。
  -V, --version     显示程序版本。

示例：
  wib.exe list-targets
  wib.exe run --help
  wib.exe run WLAN VPN"#;

pub(super) const RUN_HELP: &str = r#"usage: wib.exe run [--] [网卡名 ...]
       wib.exe run --help

按目标网卡转发 IPv4 UDP 广播。

参数：
  网卡名（可选，可重复）  默认向所有符合条件的接口转发；指定名称时只向这些网卡转发。
                          名称取自 list-targets；含空格的名称请加双引号。
选项（可选）：
  -h, --help  显示本帮助，不启动转发。
  --          后续参数均按网卡名处理；名称以连字符开头时请使用。

示例：
  wib.exe run
  wib.exe run WLAN "vEthernet (Default Switch)"
  wib.exe run -- -VPN"#;

pub(super) const LIST_HELP: &str = r#"usage: wib.exe list-targets [--help]

列出 Windows 识别的非回环网卡，无需指定网卡名，也不会启动转发。

参数与默认输出：
  无必选参数。默认每行显示一张网卡的名称、GUID 和离线状态，在线接口排在离线接口之前。
选项（可选）：
  -h, --help  显示本帮助。

示例：
  wib.exe list-targets"#;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    GlobalHelp,
    Version,
    RunHelp,
    ListHelp,
    RunAll,
    RunDirected(Vec<String>),
    ListTargets,
}

#[derive(Debug)]
pub(super) enum ParseError {
    MissingCommand,
    Invalid(String),
}

impl ParseError {
    pub(super) fn code(&self) -> u8 {
        match self {
            Self::MissingCommand => 1,
            Self::Invalid(_) => 2,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => f.write_str("缺少命令"),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

fn invalid(message: impl Into<String>) -> ParseError {
    ParseError::Invalid(message.into())
}

pub(super) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Action, ParseError> {
    let mut args = args.into_iter();
    let first = args.next().ok_or(ParseError::MissingCommand)?;
    let command = first
        .to_str()
        .ok_or_else(|| invalid("命令不是有效的 Unicode 文本"))?;
    let action = match command {
        "-h" | "--help" => Action::GlobalHelp,
        "-V" | "--version" => Action::Version,
        cmd if cmd.eq_ignore_ascii_case("run") => return parse_run(args),
        cmd if cmd.eq_ignore_ascii_case("list-targets") => match args.next() {
            None => return Ok(Action::ListTargets),
            Some(arg) if arg == "--help" || arg == "-h" => Action::ListHelp,
            Some(arg) if arg.as_encoded_bytes().starts_with(b"-") => {
                return Err(invalid(format!(
                    "list-targets：未知选项 {arg:?}，请查看 list-targets --help"
                )));
            }
            Some(arg) => return Err(invalid(format!("list-targets 不接受位置参数 {arg:?}"))),
        },
        flag if flag.starts_with('-') => {
            return Err(invalid(format!("未知全局选项 {flag:?}，请查看 --help")));
        }
        cmd => return Err(invalid(format!("未知命令 {cmd:?}，请查看 --help"))),
    };
    if let Some(extra) = args.next() {
        return Err(invalid(format!("帮助或版本选项不接受额外参数 {extra:?}")));
    }
    Ok(action)
}

fn parse_run(mut args: impl Iterator<Item = OsString>) -> Result<Action, ParseError> {
    let mut literal = false;
    let mut names = Vec::new();
    while let Some(arg) = args.next() {
        let name = arg
            .into_string()
            .map_err(|_| invalid("网卡名不是有效的 Unicode 文本"))?;
        if name.is_empty() {
            return Err(invalid("网卡名不能为空"));
        }
        if !literal {
            match name.as_str() {
                "--" => {
                    literal = true;
                    continue;
                }
                "--help" | "-h" => {
                    if names.is_empty() && args.next().is_none() {
                        return Ok(Action::RunHelp);
                    }
                    return Err(invalid(
                        "run 的帮助选项须单独使用；如为网卡名，请放在 -- 之后",
                    ));
                }
                flag if flag.starts_with('-') => {
                    return Err(invalid(format!(
                        "run：未知选项 {flag:?}；如为网卡名，请放在 -- 之后"
                    )));
                }
                _ => {}
            }
        }
        names.push(name);
    }
    Ok(if names.is_empty() {
        Action::RunAll
    } else {
        Action::RunDirected(names)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> Result<Action, ParseError> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn recognizes_commands_and_help_aliases() {
        for flag in ["-h", "--help"] {
            assert_eq!(parsed(&[flag]).unwrap(), Action::GlobalHelp);
            assert_eq!(parsed(&["RUN", flag]).unwrap(), Action::RunHelp);
            assert_eq!(parsed(&["List-Targets", flag]).unwrap(), Action::ListHelp);
        }
        for flag in ["-V", "--version"] {
            assert_eq!(parsed(&[flag]).unwrap(), Action::Version);
        }
        assert_eq!(parsed(&["LIST-TARGETS"]).unwrap(), Action::ListTargets);
        assert_eq!(parsed(&["Run"]).unwrap(), Action::RunAll);
        assert_eq!(parsed(&["run", "--"]).unwrap(), Action::RunAll);
    }

    #[test]
    fn preserves_literal_names_order_and_duplicates() {
        let names = ["  无线 A ", "VPN", "VPN", "--help", "--", "-v"];
        let action = parse(
            ["run"]
                .iter()
                .chain(&names[..3])
                .chain(["--"].iter())
                .chain(&names[3..])
                .map(OsString::from),
        )
        .unwrap();
        assert_eq!(action, Action::RunDirected(names.map(String::from).into()));
    }

    #[test]
    fn diagnoses_invalid_input_without_running() {
        assert_eq!(parsed(&[]).unwrap_err().code(), 1);
        for (args, diagnostic) in [
            (&["wrong"][..], "未知命令"),
            (&["-v"], "未知全局选项"),
            (&["run", "WLAN", "--oops"], "未知选项"),
            (&["run", "--help", "WLAN"], "单独使用"),
            (&["run", "--", ""], "不能为空"),
            (&["list-targets", "WLAN"], "位置参数"),
            (&["list-targets", "--json"], "未知选项"),
            (&["list-targets", "--help", "x"], "额外参数"),
            (&["--version", "run"], "额外参数"),
        ] {
            let err = parsed(args).unwrap_err();
            assert_eq!(err.code(), 2, "{args:?}");
            assert!(err.to_string().contains(diagnostic), "{err}");
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn rejects_non_unicode_names_even_in_literal_mode() {
        #[cfg(windows)]
        let bad = <OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[0xd800]);
        #[cfg(unix)]
        let bad = <OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]);
        let err = parse(["run".into(), "--".into(), bad]).unwrap_err();
        assert_eq!(err.code(), 2);
        assert!(err.to_string().contains("Unicode"));
    }
}
