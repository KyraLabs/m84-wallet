use m84_wallet::crypto::{WordCount, generate_mnemonic};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();

    let word_count = match args.get(1).map(|s| s.as_str()) {
        Some("24") => WordCount::TwentyFour,
        _ => WordCount::Twelve,
    };

    let mnemonic = generate_mnemonic(word_count).expect("Failed to generate mnemonic");

    print!("Mnemonic:");
    for word in mnemonic.words() {
        print!(" {word}");
    }
    println!();
}
