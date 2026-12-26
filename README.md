# Elvar's installer

The files behind Elvar's one-line install, and the test that installs them on macOS and Windows.

- `install`, `install.ps1` and `install-files/`: the files that https://app.elvarsystems.co.uk serves, from the same source.
- `test/install_smoke.py`: installs them against a stand-in on the same machine, uses what was installed, and
  on Windows takes it out again. On Windows it changes the signed-in user's profile, so it runs only on a
  machine made for one test.
- `elvar-mac-check.sh`: the same test in one file for a Mac in use. It installs into a folder of its own, macOS
  keeps it out of your home folder, and it deletes the folder: `bash elvar-mac-check.sh`.

This is a copy, written by a script. A change made here is overwritten, and pull requests are not read.
