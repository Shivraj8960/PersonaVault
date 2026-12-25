use personavault::security::admin_database_backup::{create_backup, restore_backup};
use std::{collections::HashMap, error::Error, ffi::OsString, path::PathBuf};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or(usage())?;
    match command.as_str() {
        "create" => {
            let options = parse_options(arguments, &["--source", "--output", "--passphrase-file"])?;
            let source = required_path(&options, "--source")?;
            let output = required_path(&options, "--output")?;
            let passphrase = required_path(&options, "--passphrase-file")?;
            create_backup(&source, &output, &passphrase).await?;
            println!("Encrypted, integrity-checked administrative backup created.");
            println!("Artifact: {}", output.display());
        }
        "restore" => {
            let options = parse_options(arguments, &["--backup", "--output", "--passphrase-file"])?;
            let backup = required_path(&options, "--backup")?;
            let output = required_path(&options, "--output")?;
            let passphrase = required_path(&options, "--passphrase-file")?;
            restore_backup(&backup, &output, &passphrase).await?;
            println!("Administrative backup authenticated and restored to a new verified file.");
            println!("Restored database: {}", output.display());
        }
        _ => return Err(usage().into()),
    }
    Ok(())
}

fn parse_options(
    arguments: impl Iterator<Item = OsString>,
    expected: &[&str],
) -> Result<HashMap<String, PathBuf>, Box<dyn Error + Send + Sync>> {
    let mut options = HashMap::new();
    let mut arguments = arguments;
    while let Some(flag) = arguments.next() {
        let flag = flag
            .into_string()
            .map_err(|_| "command-line options must be UTF-8")?;
        if !expected.contains(&flag.as_str()) || options.contains_key(&flag) {
            return Err(usage().into());
        }
        let value = arguments.next().ok_or_else(usage)?;
        options.insert(flag, PathBuf::from(value));
    }
    if options.len() != expected.len() {
        return Err(usage().into());
    }
    Ok(options)
}

fn required_path(
    options: &HashMap<String, PathBuf>,
    name: &str,
) -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    options.get(name).cloned().ok_or_else(|| usage().into())
}

fn usage() -> &'static str {
    "usage: backup create --source <sqlite-db> --output <new.pvdbbackup> --passphrase-file <private-file>\n       backup restore --backup <file.pvdbbackup> --output <new-sqlite-db> --passphrase-file <private-file>"
}
