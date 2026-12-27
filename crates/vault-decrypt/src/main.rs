use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use vault_core::{
    inspect_backup_with_manifest, read_manifest_file, restore_backup_with_manifest,
    verify_backup_with_manifest, RestoreEvent, MANIFEST_FILENAME,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "vault-decrypt",
    version,
    about = "Standalone offline decryption, verification, and restore CLI for VaultDrive backups"
)]
struct Cli {
    /// Read passphrase from an environment variable instead of interactive prompt
    #[arg(long, global = true, value_name = "ENV_VAR")]
    passphrase_env: Option<String>,

    /// Path to a local manifest file (use this when the manifest was kept locally instead of uploaded with chunks)
    #[arg(short, long, global = true, value_name = "MANIFEST_FILE")]
    manifest: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show manifest details (and decrypt metadata when passphrase is provided)
    Info {
        /// Directory containing manifest.vdrv.json (or omit if --manifest is passed)
        #[arg(short, long)]
        input: Option<PathBuf>,

        /// Only print unencrypted outer manifest fields (no passphrase prompt)
        #[arg(long)]
        no_decrypt: bool,
    },
    /// Cryptographically verify manifest, all chunk SHA-256 digests, AES-256-GCM frames, and tar integrity
    Verify {
        /// Directory containing the encrypted chunk_*.vdrv files (and manifest.vdrv.json unless --manifest is given)
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Decrypt, verify, and restore all files into the output directory
    Restore {
        /// Directory containing the encrypted chunk_*.vdrv files (and manifest.vdrv.json unless --manifest is given)
        #[arg(short, long)]
        input: PathBuf,

        /// Destination folder where restored files will be extracted
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn resolve_manifest_path(input_dir: &Path, explicit_manifest: Option<&Path>) -> PathBuf {
    match explicit_manifest {
        Some(p) => p.to_path_buf(),
        None => input_dir.join(MANIFEST_FILENAME),
    }
}

fn obtain_passphrase(env_var: Option<&str>) -> Result<Zeroizing<String>, String> {
    if let Some(var_name) = env_var {
        let val = std::env::var(var_name)
            .map_err(|_| format!("environment variable '{var_name}' is not set"))?;
        return Ok(Zeroizing::new(val));
    }
    let pass = rpassword::prompt_password("Enter backup passphrase: ")
        .map_err(|e| format!("failed to read passphrase: {e}"))?;
    Ok(Zeroizing::new(pass))
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Info { input, no_decrypt } => {
            let manifest_path = match (cli.manifest.as_deref(), input.as_deref()) {
                (Some(m), _) => m.to_path_buf(),
                (None, Some(dir)) => dir.join(MANIFEST_FILENAME),
                (None, None) => {
                    return Err("provide either --input <dir> or --manifest <file>".into());
                }
            };

            let manifest = read_manifest_file(&manifest_path).map_err(|e| e.to_string())?;
            println!("VaultDrive Manifest ({})", manifest_path.display());
            println!("  Format      : {}", manifest.format);
            println!("  Backup ID   : {}", manifest.backup_id);
            println!("  Cipher      : {}", manifest.cipher);
            println!(
                "  KDF         : {} (m={} KiB, t={}, p={})",
                manifest.kdf.algorithm,
                manifest.kdf.memory_kib,
                manifest.kdf.iterations,
                manifest.kdf.parallelism
            );
            println!("  Compression : {:?}", manifest.compression);
            println!("  Chunk Limit : {}", human_bytes(manifest.chunk_size_limit));
            println!("  Chunk Count : {}", manifest.chunk_count);

            if !no_decrypt {
                let pass = obtain_passphrase(cli.passphrase_env.as_deref())?;
                println!("Deriving key via Argon2id...");
                let (_, meta) =
                    inspect_backup_with_manifest(&manifest_path, &pass).map_err(|e| e.to_string())?;
                println!("\nDecrypted Backup Metadata");
                println!("  Backup Name  : {}", meta.backup_name);
                println!("  Source Folder: {}", meta.source_folder_name);
                println!("  Created UTC  : {}", meta.created_at_utc.to_rfc3339());
                println!("  Source Files : {}", meta.total_source_files);
                println!("  Source Size  : {}", human_bytes(meta.total_source_bytes));
                println!(
                    "  Encrypted Sz : {}",
                    human_bytes(meta.total_encrypted_bytes)
                );
                println!("  Chunks:");
                for c in &meta.chunks {
                    println!(
                        "    [{:03}] {}  {}  sha256:{}...",
                        c.index + 1,
                        c.filename,
                        human_bytes(c.encrypted_bytes),
                        &c.sha256_hex[..16.min(c.sha256_hex.len())]
                    );
                }
            }
            Ok(())
        }
        Commands::Verify { input } => {
            let manifest_path = resolve_manifest_path(&input, cli.manifest.as_deref());
            let pass = obtain_passphrase(cli.passphrase_env.as_deref())?;
            println!(
                "Deriving key via Argon2id and verifying backup (manifest: {})...",
                manifest_path.display()
            );

            let pb = ProgressBar::new(0);
            pb.set_style(
                ProgressStyle::with_template(
                    "{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} chunks  {msg}",
                )
                .unwrap()
                .progress_chars("=>-"),
            );
            let pb_clone = pb.clone();

            let (_, meta, files_verified) =
                verify_backup_with_manifest(&input, &manifest_path, &pass, move |ev| match ev {
                    RestoreEvent::ManifestDecrypted { metadata } => {
                        pb_clone.set_length(metadata.chunks.len() as u64);
                        pb_clone.set_message(format!("Verifying '{}'...", metadata.backup_name));
                    }
                    RestoreEvent::ChunkVerified {
                        chunk_index,
                        total_chunks,
                        encrypted_bytes,
                    } => {
                        pb_clone.set_position((chunk_index + 1) as u64);
                        pb_clone.set_message(format!(
                            "Chunk {}/{} verified ({})",
                            chunk_index + 1,
                            total_chunks,
                            human_bytes(encrypted_bytes)
                        ));
                    }
                    RestoreEvent::FileRestored { .. } => {}
                })
                .map_err(|e| e.to_string())?;

            pb.finish_with_message("All chunks & frames authenticated!");
            println!(
                "VERIFIED OK: '{}' ({} files, {} chunks, {})",
                meta.backup_name,
                files_verified,
                meta.chunks.len(),
                human_bytes(meta.total_encrypted_bytes)
            );
            Ok(())
        }
        Commands::Restore { input, output } => {
            let manifest_path = resolve_manifest_path(&input, cli.manifest.as_deref());
            let pass = obtain_passphrase(cli.passphrase_env.as_deref())?;
            println!(
                "Deriving key via Argon2id and restoring backup (manifest: {})...",
                manifest_path.display()
            );

            let pb = ProgressBar::new(0);
            pb.set_style(
                ProgressStyle::with_template(
                    "{spinner:.green} [{bar:40.green/blue}] {pos}/{len} chunks  {msg}",
                )
                .unwrap()
                .progress_chars("=>-"),
            );
            let pb_clone = pb.clone();

            let (_, meta, files_restored) = restore_backup_with_manifest(
                &input,
                &manifest_path,
                &output,
                &pass,
                move |ev| match ev {
                    RestoreEvent::ManifestDecrypted { metadata } => {
                        pb_clone.set_length(metadata.chunks.len() as u64);
                        pb_clone.set_message(format!("Restoring '{}'...", metadata.backup_name));
                    }
                    RestoreEvent::ChunkVerified {
                        chunk_index,
                        total_chunks,
                        encrypted_bytes,
                    } => {
                        pb_clone.set_position((chunk_index + 1) as u64);
                        pb_clone.set_message(format!(
                            "Chunk {}/{} verified ({})",
                            chunk_index + 1,
                            total_chunks,
                            human_bytes(encrypted_bytes)
                        ));
                    }
                    RestoreEvent::FileRestored { relative_path, .. } => {
                        pb_clone.set_message(relative_path);
                    }
                },
            )
            .map_err(|e| e.to_string())?;

            pb.finish_with_message("Restore complete!");
            println!(
                "RESTORED OK: {} files from '{}' into {}",
                files_restored,
                meta.backup_name,
                output.display()
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
