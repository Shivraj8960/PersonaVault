use personavault::security::password::hash_password;
use std::io::{self, Read};
use zeroize::Zeroizing;

fn main() {
    let mut password = Zeroizing::new(String::new());
    io::stdin()
        .take(1025)
        .read_to_string(&mut password)
        .expect("Could not read password as UTF-8");

    if password.len() > 1024 {
        eprintln!("Password input exceeds the 1,024-byte limit.");
        std::process::exit(2);
    }

    match hash_password(&password) {
        Ok(hash) => println!("{hash}"),
        Err(_) => {
            eprintln!("Password hashing failed.");
            std::process::exit(1);
        }
    }
}
