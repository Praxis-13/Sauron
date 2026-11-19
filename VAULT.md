# Encrypted directories

ScreenGuard uses gocryptfs in forward mode. Each enrolled folder has its own cipher directory. A folder such as ~/Private stays at its original path. Unlocking mounts its plaintext view. Locking performs a normal FUSE unmount. Changes made through the mount are encrypted as you work.

On Ubuntu or Debian, Settings → Encrypted directories → Install gocryptfs and set up directories downloads the configured APT package, checks that its executable runs, and installs it at ~/.local/share/screenguard/bin/gocryptfs. ScreenGuard also supports /usr/bin/gocryptfs when the per-user copy is absent. The Linux host needs /usr/bin/rsync, a usable /dev/fuse, and fusermount3 or fusermount. The Rust build remains offline. gocryptfs is an external runtime dependency. Include the entire private vault storage directory, including each cipher/gocryptfs.conf, in your encrypted backups.

## First import

Close applications using the selected folder, keep writers stopped through import, and add the directories in setup, enter and confirm the directory password, then confirm the import. Use the same vault passphrase when adding more folders. ScreenGuard passes the secret through a pipe. It copies the source into a private mounted view, syncs it, remounts the encrypted data and checks the directory using rsync checksum and metadata comparison. After verification it exchanges the original directory with an empty mount point. The original inode and its data remain in a private sibling backup directory. A process with an older open file descriptor can still write to the backup.

Unlock the vault and inspect the mounted files before deciding whether to delete the plaintext backup yourself. The Encrypted Directories tab shows the backup path. During this period a plaintext copy exists on disk. A normal desktop logout may leave a mount active, depending on session cleanup. Use Lock directories to verify the plaintext views have closed. Files placed in the empty folder while locked must be moved elsewhere before unlocking.

If the process is interrupted, leave both the cipher directory and the original folder in place. Retry the operation. Registered imports verify the recorded directory identities before completing the exchange. A pre-registration interruption can leave a private .import-* working directory in vault storage; review it separately. An unsuccessful import leaves the original data available. Never recursively delete a staging directory with a mounted view.

## Directory password

Settings skips the download when ScreenGuard finds its user-installed or system gocryptfs. The setup prompt applies the password when you enroll the first directories. Settings → Encrypted directories → Change directory password uses the current password to rewrap the keys for all enrolled directories. Refresh your encrypted backups after a change. Older backups still use their original passwords.

ScreenGuard offers no forgotten-password reset. Upstream gocryptfs supports recovery with a previously saved master key for the corresponding cipher directory.

## Earlier ScreenGuard archives

Unlocking with an old manifest present runs the previous format's recovery reader. Wrong passwords and failed integrity checks preserve the encrypted recovery files. Successful legacy restoration follows the old archive cleanup policy. Use Protect and lock separately to import the recovered folders into gocryptfs.

## Live check

On a FUSE-enabled workstation, run the disposable round-trip regression:

    cargo test --offline --test m1_vault real_mount_same_path_roundtrip -- --ignored --nocapture

The test exercises import, wrong-password rejection, unlocking at the original path, a write through the mount, busy-unmount refusal and reopening after lock. It prints its temporary directory for recovery if interrupted.
