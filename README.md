# SSHBridge 0.1.0 — Windows ↔ Linux

Not SFTP / Not TSSH

```powershell
rustup toolchain list
rustc +stable-x86_64-pc-windows-gnu -V
cargo +stable-x86_64-pc-windows-gnu test --locked --all-targets
cargo +stable-x86_64-pc-windows-gnu build --locked --release --bin bssh
.\target\release\bssh.exe --version
.\target\release\bssh.exe cpusv06
cargo install --path . --bin bssh --locked --force
```

```powershell
bssh cpusv06
```

```bash
cd /data/yourname/project
upload                     
upload -d                  
download result.json       
download *.json            
download -r results/       
download .                 
download                   
bridge list                
btrz                       
btsz result.json           
```

remote install `~/.local/share/bssh/bridge`

```bash
cargo build --locked --release --bin bridge
rustup target add x86_64-unknown-linux-musl
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
cargo build --locked --release --target x86_64-unknown-linux-musl --bin bridge
```

then

```powershell
bssh setup cpusv06 --binary .\target\x86_64-unknown-linux-musl\release\bridge
bssh cpusv06
```

## Arch

```
Windows: Rio -> bssh.exe -> ssh.exe (inherited terminal handles)
                        |  OpenSSH session / ordinary PTY ---> remote shell / tmux
                        |  encrypted RemoteForward channel <-> private remote Unix socket
                        +-- 127.0.0.1 ephemeral TCP listener / Rust file dialog
```

## Android

```bash
pkg install rust openssh git termux-api jq coreutils

termux-setup-storage

cargo install --git https://github.com/chotkrin/ssh_bridge.git \
    --bin bssh --locked --force --root "$PREFIX"
```
