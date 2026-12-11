#![forbid(unsafe_code)]

use m84_wallet::crypto::{WordCount, generate_mnemonic};
use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

const USAGE: &str = "usage: m84 [12|24]";

fn main() -> ExitCode {
    let word_count = match parse_word_count(env::args_os().skip(1)) {
        Ok(word_count) => word_count,
        Err(err) => {
            eprintln!("error: {err}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match generate_mnemonic(word_count) {
        Ok(mnemonic) => {
            print!("Mnemonic:");
            for word in mnemonic.words() {
                print!(" {word}");
            }
            println!();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_word_count(args: impl IntoIterator<Item = OsString>) -> Result<WordCount, String> {
    let mut args = args.into_iter();
    let Some(arg) = args.next() else {
        return Ok(WordCount::Twelve);
    };
    if args.next().is_some() {
        return Err("too many arguments".to_string());
    }
    match arg.to_str() {
        Some("12") => Ok(WordCount::Twelve),
        Some("24") => Ok(WordCount::TwentyFour),
        _ => Err(format!("invalid word count {arg:?}, expected 12 or 24")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn word_count_defaults_to_twelve() {
        assert_eq!(parse_word_count(args(&[])), Ok(WordCount::Twelve));
    }

    #[test]
    fn word_count_accepts_twelve_and_twenty_four() {
        assert_eq!(parse_word_count(args(&["12"])), Ok(WordCount::Twelve));
        assert_eq!(parse_word_count(args(&["24"])), Ok(WordCount::TwentyFour));
    }

    #[test]
    fn word_count_rejects_other_values() {
        for invalid in [&["18"][..], &["abc"], &[""], &["12", "24"]] {
            assert!(parse_word_count(args(invalid)).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn word_count_rejects_non_utf8_argument() {
        use std::os::unix::ffi::OsStringExt;
        let invalid = OsString::from_vec(vec![0x31, 0x32, 0xff]);
        assert!(parse_word_count([invalid]).is_err());
    }
}
