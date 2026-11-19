# Encrypted directories

ScreenGuard uses gocryptfs in forward mode. Each enrolled folder has its own cipher directory. A folder such as ~/Private stays at its original path. Unlocking mounts its plaintext view. Locking performs a normal FUSE unmount. Changes made through the mount are encrypted as you work.

On Ubuntu or Debian, Settings → Encrypted directories → Install gocryptfs and set up directories downloads the configured APT package, checks that its executable runs, and installs it at ~/.local/share/screenguard/bin/gocryptfs. ScreenGuard also supports /usr/bin/gocryptfs when the per-user copy is absent. The Linux host needs /usr/bin/rsync, a usable /dev/fuse, and fusermount3 or fusermount. The Rust build remains offline. gocryptfs is an external runtime dependency. Include the entire private vault storage directory, including each cipher/gocryptfs.conf, in your encrypted backups.

## First import

Close applications using the selected folder, keep writers stopped through import, and add the directories in setup, enter and confirm the directory password, then confirm the import. Use the same vault passphrase when adding more folders. ScreenGuard passes the secret through a pipe. It copies the source into a private mounted view, syncs it, remounts the encrypted data and checks the directory using rsync checksum and metadata comparison. After verification it exchanges the original directory with an empty mount point. The original inode and its data remain in a private sibling backup directory. A process with an older open file descriptor can still write to the backup.

Unlock the vault and inspect the mounted files before deciding whether to delete the plaintext backup yourself. The Encrypted Directories tab shows the backup path. During this period a plaintext copy exists on disk. Logging out does not lock the directories for you; a mount may stay active depending on session cleanup. Use Lock directories when you want to verify the plaintext views have closed. Files placed in the empty folder while locked must be moved elsewhere before unlocking.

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

## Review the original backup and remove encryption

After setup, open **Encrypted Directories → Open original backup** to inspect the original files in your file manager. This hidden sibling folder is an unencrypted snapshot from setup. After checking the current files in the unlocked directory, copy the snapshot to your backup destination or delete the snapshot in your file manager. A copy moved to the trash stays readable until you empty it.

Choose **Remove encryption** next to an enrolled directory and enter its current password. Close applications using that directory first. ScreenGuard restores the current encrypted contents at the original path, checks the restored files, removes the selection from settings and deletes that directory’s cipher storage. Each directory can be removed independently. Any retained first-import backup stays at the path displayed by ScreenGuard.

ScreenGuard estimates the space and file entries for all new selections on the cipher filesystem before starting an import. Removal checks the filesystem containing the original folder because the verified plaintext copy must fit alongside the encrypted data. Available space can change during a copy, and account quotas can be lower than the filesystem estimate.

If a removal is interrupted, select **Remove encryption** again. If it reports an existing private restore folder from an interrupted copy, move that folder to a private location and retry. It can contain plaintext. Once the copy is verified and recorded, ScreenGuard can resume the exchange and cleanup.

## Face unlock

Open **Settings → Encrypted directories → Face unlock settings**. Choose **Enroll face** and look at the infrared camera. You can enroll before creating any encrypted directories. Once your directories are set up, enter your current directory password and select **Enable face unlock**. You can also reach setup from the unlock dialog. ScreenGuard uses the face script bundled in the executable and the existing OpenCV environment and models under `~/.local/share/screenguard-face`. If a face is already enrolled, you can go straight to enabling face unlock.

At startup or under **Encrypted Directories → Unlock directories**, choose **Unlock with face**. A successful camera check lets ScreenGuard retrieve your saved password from the desktop Secret Service keyring. The system Python needs the `secretstorage` module (Debian/Ubuntu package `python3-secretstorage`). A locked keyring may ask for its own password. Other applications with access to your unlocked keyring may also read the saved credential. This option is for convenience within your signed-in account.

Use your ordinary directory password whenever the camera or keyring is unavailable. Run face setup again after changing the face profile, directory password, or protected directory set. To replace your face profile, choose **Forget face** and confirm. ScreenGuard deletes the local profile and clears its saved keyring password. You can then enroll again. **Forget saved password** removes the ScreenGuard credential from the default keyring and keeps your independently enrolled camera profile.
