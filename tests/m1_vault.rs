use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};


use screenguard::config::AppPaths;
use screenguard::vault::{self, Mode};
use zeroize::Zeroizing;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);


struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sg_vault_test_{}_{}_{}_{}",
            name,
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create isolated test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn vault_path_validation_and_add_path_boundaries() {
    let tmp = TestDir::new("paths");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let paths = AppPaths::from_home(home.clone());

    let priv_dir = home.join("Private");
    let sub_dir = priv_dir.join("Nested");
    let other_dir = home.join("Docs");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    // Valid ~/Private/ normalized without trailing slash
    let added = vault::add_path(&paths, "~/Private/", &[]).unwrap();
    assert_eq!(added, priv_dir);

    // Reject overlap (parent/child and duplicate)
    assert!(vault::add_path(&paths, &sub_dir.to_string_lossy(), &[added.clone()]).is_err());
    assert!(vault::add_path(&paths, &priv_dir.to_string_lossy(), &[added.clone()]).is_err());
    assert!(vault::add_path(&paths, &home.to_string_lossy(), &[other_dir.clone()]).is_err());

    // Reject $HOME, $HOME/., ./.., outside $HOME, missing, file, control chars
    let reg_file = home.join("file.txt");
    fs::write(&reg_file, b"x").unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();

    for bad in [
        home.to_string_lossy().into_owned(),
        format!("{}/", home.display()),
        format!("{}/.", home.display()),
        format!("{}/Private/.", home.display()),
        format!("{}/Private/..", home.display()),
        "~/".to_string(),
        "~".to_string(),
        outside.to_string_lossy().into_owned(),
        home.join("Missing").to_string_lossy().into_owned(),
        reg_file.to_string_lossy().into_owned(),
        format!("{}\rFAKE", priv_dir.display()),
        format!("{}\nFAKE", priv_dir.display()),
        format!("{}\0FAKE", priv_dir.display()),
    ] {
        assert!(
            vault::add_path(&paths, &bad, &[]).is_err(),
            "expected error for {bad:?}"
        );
    }

    // Reject leaf symlink and intermediate symlink inside $HOME
    let target = tmp.path().join("real_target");
    fs::create_dir_all(&target).unwrap();
    let leaf_sym = home.join("LeafSym");
    symlink(&target, &leaf_sym).unwrap();
    assert!(vault::add_path(&paths, &leaf_sym.to_string_lossy(), &[]).is_err());

    let inter_sym = home.join("InterSym");
    symlink(&target, &inter_sym).unwrap();
    fs::create_dir_all(target.join("Inner")).unwrap();
    assert!(vault::add_path(&paths, &inter_sym.join("Inner").to_string_lossy(), &[]).is_err());

    // Reject ~/.config, ~/.config/screenguard, ~/.local, ~/.local/share, ~/.local/share/screenguard, vault
    for reserved in [
        home.join(".config"),
        paths.config_dir.clone(),
        paths.config_dir.join("sub"),
        home.join(".local"),
        home.join(".local/share"),
        paths.data_dir.clone(),
        paths.vault_dir.clone(),
    ] {
        fs::create_dir_all(&reserved).unwrap();
        assert!(
            vault::add_path(&paths, &reserved.to_string_lossy(), &[]).is_err(),
            "expected reserved rejection for {}",
            reserved.display()
        );
    }

    // Allow goinfre-style symlink ancestor ABOVE $HOME
    let real_mount = tmp.path().join("real_mount");
    let goinfre = tmp.path().join("goinfre");
    fs::create_dir_all(&real_mount).unwrap();
    symlink(&real_mount, &goinfre).unwrap();
    let goinfre_home = goinfre.join("user_home");
    let goinfre_priv = goinfre_home.join("VaultTarget");
    fs::create_dir_all(&goinfre_priv).unwrap();
    let goinfre_paths = AppPaths::from_home(goinfre_home);
    assert_eq!(
        vault::add_path(&goinfre_paths, "~/VaultTarget", &[]).unwrap(),
        goinfre_priv
    );

    // Reject FIFO inside dir on encrypt
    let fifo_dir = home.join("FifoDir");
    fs::create_dir_all(&fifo_dir).unwrap();
    let status = Command::new("/usr/bin/mkfifo")
        .arg(fifo_dir.join("pipe"))
        .status()
        .unwrap();
    assert!(status.success());
    assert!(vault::execute(
        &paths,
        Mode::Encrypt,
        &[fifo_dir],
        true,
        Zeroizing::new("pw123".into()),
        None,
    )
    .is_err());
}

#[test]
fn vault_manifest_hardening_rejects_traversal_and_symlinks() {
    let tmp = TestDir::new("manifest_hardening");
    let paths = AppPaths::from_home(tmp.path().to_path_buf());
    fs::create_dir_all(&paths.vault_dir).unwrap();
    fs::set_permissions(&paths.vault_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let valid_sha = "a".repeat(64);
    let valid_dir = paths.home_dir.join("Priv");

    for bad_archive in [".enc", ".hidden.enc", "..enc", "a..b.tar.enc", "../../etc/x"] {
        let m = format!(
            "count=1\n[entry_0]\noriginal_path={}\narchive_name={}\nsha256={}\n",
            valid_dir.display(),
            bad_archive,
            valid_sha
        );
        fs::write(&paths.manifest_file, m).unwrap();
        assert!(
            vault::read_manifest(&paths).is_err(),
            "expected rejection for archive_name={bad_archive:?}"
        );
    }

    // Outside $HOME original_path rejected
    fs::write(
        &paths.manifest_file,
        format!("count=1\n[entry_0]\noriginal_path=/etc\narchive_name=vault_0.tar.enc\nsha256={valid_sha}\n"),
    )
    .unwrap();
    assert!(vault::read_manifest(&paths).is_err());

    // count=0 rejected
    fs::write(&paths.manifest_file, "count=0\n").unwrap();
    assert!(vault::read_manifest(&paths).is_err());
    fs::remove_file(&paths.manifest_file).unwrap();

    // Symlinked manifest.ini rejected
    let victim = tmp.path().join("victim.ini");
    fs::write(&victim, "count=1\n").unwrap();
    symlink(&victim, &paths.manifest_file).unwrap();
    assert!(vault::count(&paths).is_err());
    fs::remove_file(&paths.manifest_file).unwrap();

    // Symlinked vault_0.tar.enc rejected during decrypt
    fs::write(
        &paths.manifest_file,
        format!(
            "count=1\n[entry_0]\noriginal_path={}\narchive_name=vault_0.tar.enc\nsha256={valid_sha}\n",
            valid_dir.display()
        ),
    )
    .unwrap();
    let victim_enc = tmp.path().join("victim.enc");
    fs::write(&victim_enc, b"anything").unwrap();
    symlink(&victim_enc, paths.vault_dir.join("vault_0.tar.enc")).unwrap();
    assert!(vault::execute(
        &paths,
        Mode::Decrypt,
        &[],
        true,
        Zeroizing::new("pw".into()),
        None,
    )
    .is_err());
}


#[test]
fn failed_import_keeps_source_and_does_not_create_archives() {
    let tmp=TestDir::new("failed-import");
    let p=AppPaths::from_home(tmp.path.clone());
    let dir=p.home_dir.join("Private");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("note"),b"original").unwrap();
    let result=vault::execute(&p,Mode::Encrypt,&[dir.clone()],true,Zeroizing::new(String::new()),None);
    assert!(result.is_err());
    assert_eq!(fs::read(dir.join("note")).unwrap(),b"original");
    assert_eq!(vault::count(&p),Ok(0));
    assert!(!p.manifest_file.exists());
}

#[test]
fn recover_old_archive_then_offer_import() {
    use sha2::{Digest,Sha256};
    let tmp=TestDir::new("legacy");
    let p=AppPaths::from_home(tmp.path.clone());
    let dir=p.home_dir.join("Private");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("note"),b"original").unwrap();
    fs::create_dir_all(&p.vault_dir).unwrap();
    fs::set_permissions(&p.vault_dir,fs::Permissions::from_mode(0o700)).unwrap();
    let tar=p.home_dir.join("fixture.tar");
    assert!(Command::new("/bin/tar").arg("-cf").arg(&tar).arg("-C").arg(&p.home_dir).arg("Private").status().unwrap().success());
    let archive=p.vault_dir.join("vault_0.tar.enc");
    assert!(Command::new("/usr/bin/openssl").args(["enc","-aes-256-cbc","-pbkdf2","-iter","200000","-salt","-pass","pass:test-fixture","-in"]).arg(tar).arg("-out").arg(&archive).status().unwrap().success());
    let sha=format!("{:x}",Sha256::digest(fs::read(&archive).unwrap()));
    fs::write(&p.manifest_file,format!("count=1\n[entry_0]\noriginal_path={}\narchive_name=vault_0.tar.enc\nsha256={sha}\n",dir.display())).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let recover=|pw:&str| vault::execute(&p,Mode::Startup,&[],true,Zeroizing::new(pw.into()),None);
    assert!(recover("wrong").is_err());
    assert!(archive.exists());
    assert!(recover("test-fixture").unwrap().decrypted);
    assert_eq!(fs::read(dir.join("note")).unwrap(),b"original");
}

#[test]
#[ignore = "requires installed gocryptfs and a usable /dev/fuse"]
fn real_mount_same_path_roundtrip() {
    roundtrip(false);
}

#[test]
#[ignore = "downloads gocryptfs with APT and requires a usable /dev/fuse"]
fn user_install_and_mount_roundtrip() {
    roundtrip(true);
}

fn roundtrip(install: bool) {
    // Keep the fixture for recovery if a live mount fails.
    let tmp=std::mem::ManuallyDrop::new(TestDir::new("live-fuse"));
    let p=AppPaths::from_home(tmp.path.clone());
    eprintln!("gocryptfs test home: {}",p.home_dir.display());
    if install {
        vault::install_gocryptfs(&p).unwrap();
        assert_eq!(vault::gocryptfs_path(&p).unwrap(), p.data_dir.join("bin/gocryptfs"));
    }
    let dir=p.home_dir.join("Private");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("note"),b"first").unwrap();
    let run=|mode,pw:&str| vault::execute(&p,mode,&[dir.clone()],true,Zeroizing::new(pw.into()),None);
    let result=run(Mode::Encrypt,"test").unwrap();
    assert!(!result.warnings.is_empty());
    assert!(dir.is_dir() && !dir.join("note").exists());
    assert_eq!(vault::count(&p),Ok(1));
    assert!(run(Mode::Decrypt,"wrong").is_err());
    run(Mode::Decrypt,"test").unwrap();
    assert_eq!(fs::read(dir.join("note")).unwrap(),b"first");
    fs::write(dir.join("note"),b"second").unwrap();
    let held=fs::File::open(dir.join("note")).unwrap();
    assert!(run(Mode::Encrypt,"").is_err());
    drop(held);
    run(Mode::Encrypt,"").unwrap();
    run(Mode::Decrypt,"test").unwrap();
    assert_eq!(fs::read(dir.join("note")).unwrap(),b"second");
    run(Mode::Encrypt,"").unwrap();
    let second = p.home_dir.join("Second");
    fs::create_dir(&second).unwrap();
    fs::write(second.join("note"), b"another directory").unwrap();
    vault::execute(&p, Mode::Encrypt, &[second.clone()], true, Zeroizing::new("test".into()), None).unwrap();
    assert!(vault::change_password(&p, "incorrect", "updated").is_err());
    vault::change_password(&p, "test", "updated").unwrap();
    assert!(run(Mode::Decrypt,"test").is_err());
    run(Mode::Decrypt,"updated").unwrap();
    assert_eq!(fs::read(dir.join("note")).unwrap(), b"second");
    assert_eq!(fs::read(second.join("note")).unwrap(), b"another directory");
    run(Mode::Encrypt,"").unwrap();
    drop(std::mem::ManuallyDrop::into_inner(tmp));
}
