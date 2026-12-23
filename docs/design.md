# mailcover v2: self-service over SSH, paid with Monero

As of: 2026-12-20, revision 5. Revision 1 was attacked by two independent reviewers (security and
privacy, technical feasibility), revision 2 by the security reviewer a second time. All findings are
incorporated, section 16 lists them.
The top priority is zero knowledge.

## 1. Goal

Anyone can use mailcover without an account, password or name. Anyone who has an SSH key and pays with
Monero creates cover addresses themselves, on the Mac via the terminal, on the iPhone via the app, or straight from a
password manager (section 18). The server knows
nothing it does not need for the mail currently in transit, and nothing readable lies on the disk.

**Non-goals:** web interface, passwords, replies under the alias, subscriptions, recovery via the
mail address, statistics, logs, spam filters with content inspection.

## 2. Decisions

| Topic | Decision |
|---|---|
| Identity | The SSH key is the account. No account key, no password. Recommended and set up this way by `mc` and the shortcut: a dedicated key just for mailcover |
| SSH server | Built into mailcover, `golang.org/x/crypto/ssh`, port 22 on `ssh.mailcover.de` |
| Website | Static on Cloudflare Pages at `mailcover.de` and `www`, not on the VM |
| Admin | OpenSSH on port 2222, only from the Proxmox host |
| Disk | No full disk encryption (too cumbersome to operate). The protection lies in the files themselves |
| Payment | Monero via vouchers, one-time payment, no subscription |
| Monero | 100 aliases €6.49, 500 aliases €12.99. Pull remains fixed in XMR. |
| Apple (Germany) | 100 aliases 7.49 €, 500 aliases 14.99 €, a pull year 34.99 € (non-renewing subscription). Older transactions retain their original credit amounts. |
| Credit | One point per alias created, deleting refunds nothing |
| Free aliases | 3 once per iPhone in the iOS app (`free <token>`, Apple DeviceCheck), only for a new account. Forwarding still needs a confirmed address. Pull is never free. Apple learns that this iPhone asked; we learn nothing about the device and store no token |
| Confirmation | The user sends a mail to mailcover, checked via DKIM. mailcover never sends mails of its own |
| Targets | An alias forwards only to a confirmed address of its account, at most 3 per account |
| Monero | Two view-only wallets on two independent third-party nodes, rootless Podman containers in the VM. A payment counts only if both see it. No own node |
| Pull | Optional: mails to pull aliases are not forwarded, but encrypted on receipt to the Ed25519 key (age) and held for 72 h for pickup. 30 € per year, 20 aliases included, without a target address. In the iOS app with opt-in notifications over APNs that carry no content. Section 17 |
| API | Optional HTTPS endpoint `api.mailcover.de:443` for password managers, in the request formats of addy.io and SimpleLogin. A token per confirmed address, which is a device of its account. Certificate from Let's Encrypt over TLS-ALPN-01, on the VM, not behind Cloudflare. Section 18 |
| Dependencies | Go standard library and `golang.org/x/crypto`. Nothing else in the Go code |

## 3. Threat model

The disk is not encrypted. The files themselves carry the protection: without an alias or a public
SSH key they reveal no targets, aliases or accounts. Changes overwrite the affected slots
in place, instead of creating new copies of the file.

| Attacker | learns | does not learn |
|---|---|---|
| Thief of the disk, of snapshots or backups, without an alias and without a public SSH key | Number of occupied slots, total outstanding credit, revenue and payment times from the wallet | Targets, aliases, accounts, who paid for what |
| plus a public SSH key | whether this key has an account, its credit and number of addresses | the addresses (only guessing against Argon2id), the aliases |
| plus an alias | the target of this alias | which account, other aliases |
| Sender, shop | only the cover address | target, account, other aliases |
| Someone on the internet | that the service exists | whether someone else's key has an account |
| Holder of an API token (e.g. whoever reads the password vault) | can create aliases to the token's address, spending credit, until it is revoked | the address itself (sealed with `dk`), the aliases, other addresses of the account |
| Takeover of the wallet container | incoming payments with amount | vouchers, accounts, mails |
| Takeover of the running VM or the Proxmox host | everything currently passing through and in RAM, plus everything from the first row | targets of past mails, aliases it does not know |

**Known residual risks, deliberately accepted:**
- The running server sees the sender address during `verify` and the target for every mail.
- DKIM proves the domain, not the mailbox. Anyone who may send signed mail with someone else's sender at a provider
  (shared hosting, colleagues in companies) can confirm an address of that domain.
- DKIM keys of large providers (gmail.com, outlook.com) are in unsigned DNS zones. An
  attacker on the network path of the VM could forge them. The own recursive resolver makes this harder, but does not
  prevent it.
- Without full disk encryption, a thief of the disk sees how many slots are occupied and how much revenue
  there was. Who uses which address and who paid, they do not see.
- Two third-party nodes that collude could fake payments. The damage would be aliases given away
  for free.
- Anyone who also uses their public SSH key elsewhere (GitHub) makes their account findable for someone with
  the file. Hence the dedicated key.
- Anyone who sees the network traffic of the VM (hoster, network path) can correlate incoming and outgoing mails by time
  and thus match an alias to a target, without touching the server. With little traffic this is
  easy.
- The user's mail provider sees all their aliases, because every mail arrives there with its alias.
- Anyone who has the file, even from a backup, and an alias reads the target of that alias. Authorities often know
  aliases from a complaint. What is protected is the whole, not the single known alias.
- Anyone who has the file and the public key can check with one attempt whether a suspected address belongs to the
  account. Argon2id only protects against reading out all addresses.
- Anyone who compares two backups (or snapshots) sees which slots changed together, for example
  two aliases created in the same minute. Writing in place limits this to the
  changed slots, it does not prevent it.
- Anyone who reads along in the target mailbox (shared mailbox, family, company) can delete aliases pointing there via `stop-…@`.
  Intended: the target decides whether it wants mail.
- The local part is compared in lower case (`Abc@` = `abc@`), as with almost all providers.
- All pull aliases of an account point to the same mailbox. Anyone who has the file and two pull aliases sees
  that they belong together, as with two forwards to the same address.
- Limits per alias are checked at `RCPT` and counted after `DATA`. Concurrent connections
  can exceed them by a few mails.
- One delivery runs per MX IP. Anyone who knows two aliases and sends a large mail to the first sees, from
  an immediate 451 after `DATA` for the second, whether both targets currently use the same MX IP (if no
  other MX of the domain is free either). With large providers this only means "same provider", with an own
  domain that runs its own MX "same domain". The mailbox itself stays hidden: other addresses of the same
  domain look the same.
- Pull aliases of an account share one mailbox. Anyone who fills it up to the quota through one alias sees,
  from the 452 for another pull alias, that both belong together. With a 200 MB quota and 100 MB per sender
  IP and hour this takes two IPs or two hours, as long as the owner does not fetch. The quota protects the
  disk and stays.
- Used vouchers are forgotten after 5 months, they are payable for 90 days after block height. Only
  if blocks came significantly slower for months could a voucher count twice.
- Run `mc migrate` before launch, not while users are already deleting aliases: a resumed run
  brings back a v1 alias deleted in the meantime.
- A cached MTA-STS policy applies until `max_age`, even if the recipient publishes a new one earlier.
  The consequence would be delayed delivery, never unprotected delivery.
- An API token works without the SSH key. Whoever reads the password vault where it is kept can create aliases to its
  address and spend the credit, until `revoke`. They cannot read the address, list aliases or delete them.
- Over the API the server sees the client IP and the time an account creates an alias, as over SSH. The website the
  password manager names (in the body, and for SimpleLogin also as `?hostname=` in the URL) is discarded unparsed,
  but it does pass through RAM.
- `forget` stops the tokens of an address only until it is confirmed again. `keys` cannot say which address a token
  is for (the server does not know): whoever is unsure revokes all tokens and makes new ones.
- The API certificate is in the public Certificate Transparency logs. They show that `api.mailcover.de` exists, nothing
  about its users.
- DKIM verification accepts RSA keys from 1024 bits, because some large senders still use them. A
  1024-bit key can be cracked by states; the damage would be a target address confirmed by someone else.

## 4. Flow for users

```
ssh ssh.mailcover.de buy 100             # payment address, amount, voucher m-…
                                        # pay, valid after 3 confirmations (approx. 6 min.)
ssh ssh.mailcover.de redeem <voucher> # account is created, 100 credits
ssh ssh.mailcover.de verify             # shows v-…@mailcover.de and a subject code
                                        # send a mail there from the real address, subject exactly the code
ssh ssh.mailcover.de new you@gmail.com   # cover address
ssh ssh.mailcover.de off <alias>        # delete
ssh ssh.mailcover.de status             # credit, number of addresses and devices
ssh ssh.mailcover.de forget you@gmail.com # afterwards aliases to this address can no longer be deleted
ssh ssh.mailcover.de link               # code for another device
ssh ssh.mailcover.de link <code>        # on the new device
ssh ssh.mailcover.de keys | revoke <n>  # show and remove devices
ssh ssh.mailcover.de help
```

- Unknown keys may only use `help`, `buy`, `redeem` and `link <code>`. Their responses look the same for every
  key.
- Responses are short lines of text, exit status 0 or 1.
- On first use, `mc` creates `~/.ssh/mailcover` and uses only this key (`IdentitiesOnly`).
  As its first step, the website shows the same for plain `ssh`: a dedicated key and a `Host` entry with
  `IdentitiesOnly yes`. Otherwise SSH offers the server all keys, including the one for GitHub, and GitHub
  publishes every user's keys.
- iPhone: three signed shortcuts from the website. "Set up mailcover" guides through `buy`, opens the
  wallet via a `monero:` link, waits, redeems, calls `verify` and opens the finished mail. In addition "New
  cover address" and "Delete cover address".

## 5. Storage

A single file `mailcover.bin` of fixed size with three areas and a journal. Changes write
only the affected slots, in place (`pwrite`), under `flock`:

1. all new slots and the new header into the journal (fixed size, with checksum), `fsync`
2. write them to their positions, `fsync`
3. overwrite the journal with random data, `fsync`

After a crash, a valid journal is replayed at startup. This way `redeem` (voucher and account) and
`new` (alias and account) are always written completely or not at all, and no old copies of the file are created.

All derivations: HKDF-SHA256 with salt `mailcover-v2` and info with prefix `mailcover/v2/`. All records:
id(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(k, plaintext, AD = id). Free slots are random data.

### 5.1 Header

- Magic `MCOVER03`, sizes of the areas
- Occupancy bitmaps of the three areas and the sum of outstanding credit, encrypted with the
  data key `dk`
- `dk` is stored in a file in the data directory and additionally in up to 8
  owner slots as today, so that the admin can get to it via the owner key even without the file

### 5.2 Aliases

- 65,536 slots of 328 bytes to start with, growable to 1,048,576 (section 5.5), as in v1: plaintext = length(1) ‖ target(≤ 254) ‖ padding up to 256
- **No account marker.** An alias does not reveal which account it belongs to.
- `off` is allowed if Argon2id(target of the alias) matches a confirmed address of the account. The
  server sees the target anyway as soon as it opens the record with the alias.
- **Existing v1 data:** records are taken over unchanged (same format, derivation with
  `mailcover-v1`) and spread across random slots. Lookup tries v2, then v1. `new` checks both
  ids, so that no alias is created twice.

### 5.3 Accounts

- 65,536 slots of 192 bytes. Two kinds in the same format:
- **Key record:** id from SHA-256 of the SSH key in wire format (`key.Marshal()`). Content: account ID,
  device label (4 bytes: slot of this key record(2) ‖ its id[:2]; older labels are 4 random bytes).
  Labels reveal nothing about other keys of the account.
- **Account record:** id and key from the account ID (32 bytes random). Content: credit(4) ‖
  3 × Argon2id(address, salt = account ID, 16 bytes) ‖ 5 × device label(4) ‖ counter.
- Argon2id m = 64 MiB, t = 3, p = 1. At most 2 computations at the same time, only after login and
  rate check.

### 5.4 Vouchers

- 65,536 slots of 64 bytes. id = HKDF(voucher, "voucher-id"), encrypted with HKDF(voucher,
  "voucher-key").
- Content: amount already credited in piconero.
- A voucher can be redeemed until 90 days after the block height of its first payment, checked with the exact
  height from the wallet. Admin vouchers carry a signed expiry date.
- Release without opening: in the encrypted header, the month of occupation is stored next to the bitmap bit. A slot
  only becomes free when this month is at least 4 months in the past, so safely after the deadline has passed.

### 5.5 Capacity

- `buy` only sells as long as outstanding credit plus occupied aliases stay below 80 % of the alias slots. The
  reserve covers sold vouchers that have not yet been redeemed. A paid `redeem` is never rejected due to capacity.
- `mc grow <slots>` enlarges the alias area in steps of 65,536 while the server runs: it writes a new
  file in which every record keeps its slot number, renames it over the old one, and the server reopens
  it. The file length alone says how many slots there are. Accounts and vouchers stay at 65,536.

## 6. SSH server

- `golang.org/x/crypto/ssh`, kept up to date, govulncheck on every build.
- **All algorithms set explicitly**, because the library otherwise offers SHA-1:
  - Key exchange `mlkem768x25519-sha256`, `curve25519-sha256`
  - Ciphers `aes256-gcm@openssh.com`, `chacha20-poly1305@openssh.com` (AEAD only, hence no MACs)
  - Client signatures `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`
  - RSA from 2048 bits, checked in the callback
- **Host keys:** Ed25519 and ECDSA P-256, 0600 in the data directory. Fingerprints on the website, SSHFP in
  DNS (only helps clients with a validating resolver).
- **Login:** only `VerifiedPublicKeyCallback`, which runs only after the signature has been verified. It accepts every
  key and puts SHA-256(`key.Marshal()`) into `Permissions.Extensions`. After that only this value
  from `ServerConn.Permissions` counts (CVE-2024-45337). A test replays the attack. Account lookup only after
  login.
- **No oracle:** Because every key is accepted, the server also answers the request without a
  signature the same way for every key. Whether a key has an account cannot be learned by anyone who only knows the
  public key. A test checks this with a foreign key.
- **Session:** exactly one `session` channel, exactly one `exec`, command at most 512 bytes ASCII. Everything else
  is answered with `false`, not with an abort (macOS sends `env`). Global requests are discarded,
  other channels rejected with `Prohibited`, `exit-status` before closing.
- **Deadlines:** deadline of 10 s until the end of the handshake, session 30 s.
- **Limits:** 3 login attempts, 5 connections per IP (IPv6 per /64), 100 in total, 20 new per IP and
  minute in the app, nftables limit to match.
- Fuzzing for the command parser.

## 7. Payment

### 7.1 Vouchers

- `buy 100|500`: `m-` and base32 of a random nonce (16 bytes), credits (4), piconero (8), last block (8)
  and HMAC-SHA256 truncated to 16 bytes under a dedicated key derived from dk. Legacy `g20-` and `g100-`
  vouchers keep their original XMR prices and credits.
- Payment ID = 8 bytes HKDF(voucher, "payment-id"). mailcover computes the integrated address itself
  (Keccak from `x/crypto/sha3`, Monero Base58), without a wallet call.
- Response: address, amount, voucher, `monero:<address>?tx_amount=…`. Nothing is stored at purchase.
- `redeem`:
  1. Wallet synced? Otherwise "not ready yet", never "not paid".
  2. Payments to the payment ID with at least 3 confirmations (until 2026-12-20: 10) and `unlock_time = 0`, counted once per output key
     (output public key), so that the "burning bug" counts nothing twice. Which RPC response provides the
     output keys will be clarified on stagenet.
  3. The server fetches the Kraken XMR/EUR ask every five minutes independently of purchases.
     A missing quote, a spread above 5% or a rate older than 15 minutes prevents new alias quotes.
     Round down to a millionth of an XMR. The full payment must land within 720 blocks to lock
     the quoted amount. Later payments use the rate at redemption. An on-time payment remains
     redeemable for 90 days even during a rate outage.
  4. Underpayments can be topped up. Legacy vouchers and Pull still use the configured XMR amounts.
- mailcover asks the wallet for all payments since a height and filters itself. This way the wallet does not learn
  when which voucher is redeemed.

### 7.2 Admin vouchers

- For giving away. Signed with an Ed25519 key that never lies on the VM (Mac). The VM only knows the
  public key. Use is recorded as with paid vouchers.

### 7.3 Node and wallet

- **No own node.** It would need about 100 GB and a lot of RAM, for amounts of 5 to 15 €.
- **Two wallets** (`monero-wallet-rpc`, view-only) in two containers, each on a different
  well-known third-party node. TLS is not done by the wallet, but by `mailcover nodeproxy` on 127.0.0.1: it
  connects only to the fixed IP of the node and checks the certificate and hostname against the system CAs. Reason
  (tested on stagenet and mainnet): a pinned fingerprint breaks at every renewal of the
  Let's Encrypt certificates, and with a CA file the wallet does not check the hostname, so any
  valid certificate would do. The wallet containers themselves may not reach the network at all. A payment counts only if both wallets report it with the same
  transaction, same amount and same height. A single malicious node can thus fake nothing.
- **Nodes**, fixed on 2026-12-20 (both mainnet, valid TLS, different operators and countries):
  `NODE1=node.monerodevs.org:18089:192.99.8.110` (monerodevs, OVH Canada) and
  `NODE2=monero.stackwallet.com:18081:15.204.197.8` (Stack Wallet, OVH USA). If an operator changes the IP, the payment check
  stalls until the firewall is adjusted (safe failure, no false payment).
  Until 2026-12-20 NODE2 was xmr.cryptostorm.is, the node failed on the first day of sales (502).
  Cake Wallet rejected: DNS TTL 10 s, the IP probably changes.
  Open: several nodes per wallet for fallback, so that an outage does not stop sales.
- Third-party nodes only see that blocks are being fetched. Which payment belongs to whom, they do not see.
- Wallet cache on disk, so that the whole chain is not read again after a restart.
  `--log-file /dev/null`. Before every "not paid" response, check whether both wallets are synced.
- Official binaries, `hashes.txt` checked against binaryFate's GPG key
  (81AC 591F E9C4 B65C 5806 AFC3 F0AF 4D46 2A0B DF92).
- Containers: dedicated user `monero` with subuid/subgid and linger, file system read-only except for data,
  no capabilities, `no-new-privileges`, memory limits.
- Wallet RPC on 127.0.0.1 with `--rpc-login`. nftables in the output hook, before `oif lo accept`: to the RPC port
  only `meta skuid mailcover`, from the user `monero` only the two node addresses.
- mailcover uses only read-only calls: `get_height`, `get_bulk_payments` and, if needed for the output keys,
  `get_transfer_by_txid`.
- Retest on stagenet before every Monero hard fork (FCMP++/Carrot). According to the
  Carrot specification, integrated addresses are retained.

## 8. Confirmation of the target address

1. `verify`: token T (16 bytes) and code C (10 characters Base32). In RAM: T → (account ID, C),
   30 minutes, single use, at most 2 open per account.
2. The user sends a mail to `v-<T>@mailcover.de` with the subject exactly `mailcover C`. SMTP only accepts `RCPT v-…`
   if T is in RAM. Mail at most 64 KB.
3. Check, everything must match:
   - envelope sender not empty
   - exactly one each of `From`, `To`, `Subject`, `Date`. `To` contains `v-<T>@mailcover.de`. If `To` is in `h=`, it must be
     the signed instance (otherwise a signed mail could be redirected to someone else). `From` parsed with `net/mail`, exactly one address, ASCII only,
     no groups, no quotes in the local part
   - `Subject` is exactly `mailcover C`, case-insensitive. This makes out-of-office replies, helpdesk confirmations and "Re:" replies fail,
     which an attacker could otherwise use to confirm other people's addresses
   - none of these headers: `Auto-Submitted` other than `no`, `Precedence: bulk|junk|list`, `List-Id`,
     `In-Reply-To`, `References`
   - at most 5 DKIM signatures. Only a valid signature counts whose `d=` equals the From domain
     or a parent domain. It must have `From` and `Subject` in `h=`, must not have `l=`, `x=`
     is respected
   - freshness: `t=` at most 1 hour old, or without `t=` a signed `Date` within 1 hour
   - algorithm `rsa-sha256` (RSA from 1024 bits) or `ed25519-sha256`, canonicalization relaxed or simple
4. Passed: Argon2id(From address) into the account, delete T, `250`. Otherwise `550`.

Microsoft does not sign `To`. For such senders a residual risk remains: anyone who gets the victim to send a mail
with the subject `mailcover C` to the attacker can pass it on. The word mailcover in the subject
makes the trick visible to the victim. Freshness and single use come from T and C.

**One spelling for addresses** for `verify`, `new`, `off`, `forget`: all lower case, ASCII only, exactly one
`@`, no quotes. Plus addresses and dots stay as they are: `du+shop@gmail.com` must
be confirmed on its own.

**Parent domain without the Public Suffix List:** Anyone who signs with `d=X` controls the DNS of X and thus
also all subdomains.

**DNS:** Own recursive resolver (Unbound, without forwarding, container in the host network). mailcover queries
only it via 127.0.0.1:53. This way no central resolver sees which domains mailcover looks up.

## 9. Mail flow and abuse

- An alias forwards only to a confirmed address of its account.
- **No own DMARC, SPF or blocklist checks.** The target checks DMARC itself, and because mailcover
  forwards during the connection, its rejection goes straight back to the sender. Blocklists
  would report sender IPs to third parties and require a license for paid services. ARC follows later.
- **Victim emergency brake:**
  - `abuse@` and `postmaster@` go to the admin's address.
  - `stop-<alias>@mailcover.de`: A mail from the target of this alias, with the same rules as in section 8
    (`To` contains the stop address, subject `mailcover stop <alias>`), deletes the alias. The alias in the subject
    binds the signature to this alias, even if the provider does not sign `To`. Forwarded mails
    carry `X-Mailcover-Stop` for this with a ready-made mailto link. `X-Mailcover-Alias` shows every recipient the alias.
  - The admin can delete any alias they know.
- **Limits, in RAM only:**

| Limit | Value |
|---|---|
| delivered mails per alias | 50 per hour |
| concurrent deliveries per MX IP, per sender IP (IPv6 per /64), in total | 1, 2, 16 |
| memory for mails being delivered | 256 MB, slots allocated by size |
| delivery deadline per MX, in total | 2 min., 5 min. |
| abort if the target or the sender (DATA) is too slow | below 1 KB/s after 30 s |
| new aliases per account | 20 per day |
| `buy`, `redeem`, `link <code>` per IP | 10 per hour each |
| `verify` per account | 5 per day |
| devices per account (API tokens included) | 5 |
| new API tokens per account | 5 per day |
| API requests per IP | 30 per minute (every request), 8 connections, 2,048 in total, idle connections closed after 5 s |
| wrong API tokens per IP | 200 per hour, then all its requests wait for the next hour |
| Alias creation attempts per account | 60 per day over HTTPS with a valid token and 60 over SSH (including Tor). Only successful creations count toward the shared 20. |

No limit depends on the target address, neither a counter nor a slot: a sender who knows two aliases
would otherwise see from a rejection or the reply time whether they have the same target. Mails to the same
target are therefore delivered at the same time. An account is limited by the number of its aliases (20 new
per day) times 50 mails per alias and hour. The limit of one delivery per MX IP and 16 in total protects the
providers; a slow or malicious target still binds only one slot per MX IP.

## 10. Devices

- `link` on a device with an account: code with 64 bits (13 characters Base32), in RAM for 10 minutes.
- `link <code>` on a new device: creates a key record with the same account ID. Rejected if
  the key already has an account. Limits per IP and in total.
- `keys` shows the labels of the devices, the own one marked. `revoke <n>` blocks a label in the account record;
  the associated key record is deleted at the same time (its slot is in the label). Older labels without a
  slot: the record is rejected and deleted at the next login, at `redeem` or at `link <code>`.
  The last one stays. `link` issues 10 codes per account per day, `revoke` works 10 times per day.

## 11. Admin

- OpenSSH on port 2222, only from the Proxmox host. SELinux does not know 2222 on FCOS: a CIL module in the Butane file
  assigns the port to `ssh_port_t`. The Proxmox console remains as emergency access.
- Admin commands with the owner key: alias to any target, delete alias, create account directly
  (`mc account <public-key> <address> <credits>`), sign vouchers (on the Mac).
- CLI and server write following the same pattern: lock, load, modify, replace atomically. The server reloads
  after every change made by another process.

## 12. Operations

- **No secrets in the Butane or Ignition file.** It lies on the Proxmox host. View keys, `dk`,
  owner slots, RPC access and host keys are created on or only arrive on the VM after the first boot.
- **No ZFS snapshots** of the volume on the Proxmox host.
- **VM:** 3 GB RAM, 2 vCPU, disk as today plus about 5 GB. mailcover `MemoryMax=512M`,
  `GOMEMLIMIT=400MiB`, 768 MB per wallet.
- **Firewall inbound:** 25, 22 and 443 open (22 and 443 rate-limited per IP), 2222 only from the Proxmox host.
- **Firewall outbound:** as today, plus the two node addresses only for `monero`, DNS only for Unbound.
  The user `tor` may make outbound TCP connections to any port (Tor relays), nothing else.
- **Backup:** the whole VM once a day into the existing backup server, encrypted there on the client side,
  kept for 7 days. The key lies on the host, which sees the VM anyway; the backup server only sees
  encrypted blocks. From v2 on, the copy also contains host, onion and view keys, so the
  short retention remains mandatory. The snapshots are crash-consistent, not application-consistent: the journal from
  section 5 makes a half-written state whole again at startup. Consequence for `off`: a deleted
  alias remains in old backups for about a week. This is stated on the website.
- Updates: Zincati as today, mailcover via `scp`, container images versioned.

## 13. Trust

Nobody can see from the outside what runs on a server. Full proof is only possible with remote
attestation in a confidential VM, which the Hetzner server cannot do. The plan therefore makes everything else
verifiable and limits what we ourselves can know.

### 13.1 Open, reproducible code

- **Repo public** under AGPL, at the latest at launch. Before that, check the whole Git history for secrets
  (gitleaks and by hand).
- **Reproducible build:** fixed Go version (`toolchain` in go.mod), modules pinned via go.sum,
  `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w -buildid="`. A script `deploy/release.sh`
  builds and prints the SHA-256. Anyone can rebuild it and must get the same hash.
- **Two independent builds per version:** GitHub Actions and locally on the Mac. Only if both hashes
  are equal is there a release. A tampered build machine is caught this way.
- **Public log:** GitHub Actions signs the release without its own key via Sigstore (certificate
  with workflow and commit) and records it in the public log Rekor. There it is recorded forever which hash
  was built from which commit.
- **Deploy only with a log entry:** Before installing, the installation script on the VM checks with
  `cosign verify-blob` the signature, workflow, commit and Rekor entry. Without a valid entry nothing is
  installed, not even by the admin.
- **`ssh ssh.mailcover.de version`** shows the commit and SHA-256 of the running program. This is a claim
  by the server itself, not proof. Together with the log, however, any deviation would be noticed, and we would have to
  admit it.
- The Actions workflows are pinned (actions referenced by commit hash, minimal permissions,
  `id-token: write` only for signing).

### 13.2 Knowing less

- **Tor:** an onion service (v3) for SSH. Tor runs as a rootless container and forwards to a dedicated
  port of mailcover (127.0.0.1). Over Tor we see no IP address. Because all connections there come from
  127.0.0.1, this port has its own limits per key and in total, plus Tor's
  proof-of-work protection against overload (`HiddenServicePoWDefensesEnabled`). The onion key lies only
  on the VM.
- **Self-hosting:** The website points to it clearly. The guide in the repo stays up to date.

### 13.3 What we say openly

The website states explicitly: to forward a mail, the server must read its target. This applies to
every forwarding service. The mail is only in memory while it is being forwarded,
usually a few seconds, and is never written to disk. In addition: anyone who knows an alias and gets our
file reads the target of that one alias. A compromised server sees what it forwards from then on.
Deleted aliases remain in encrypted backups for up to 7 days.

### 13.4 Later

- External audit with a published report
- Transparency report and warrant canary
- Remote attestation, as soon as it is affordable

## 14. Build phases

1. **Preliminary tests (one day each):**
   - Mini SSH server in Go against iPhone shortcuts: key exchange, host keys, behavior on exit 1
   - collect real DKIM headers from Gmail, iCloud, Outlook, GMX, web.de, Proton and Yahoo and check the rules from
     section 8 against them
2. **Enlarge the VM** to 3 GB RAM and 2 vCPU.
3. **Storage MCOVER03:** one file, three areas, migration from v1, admin commands, admin vouchers.
4. **SSH server** on port 22, OpenSSH on 2222. Existing users (such as iPhone shortcuts) are created as accounts via `mc account`,
   their existing commands `new` and `off` keep working. mcuser is only dropped afterwards.
5. **DKIM verification**, `verify`, `forget`, `stop-…@`, Unbound.
6. **Clarify legal matters** before accepting money: business registration, taxes, TKG (German Telecommunications Act), Impressum (German legal notice), terms.
7. **Monero:** two wallets on two nodes, `buy` and `redeem`, everything on stagenet first.
8. **Trust:** reproducible build, two builds, Sigstore and Rekor, verified deployment,
   `version`, Tor onion service.
9. **Website and shortcuts.** Pull (section 17) is built, ships with the same release.
10. **Check history, make repo public,** fuzzing.
11. **Independent review as the gate to launch:** at least one reviewer who did not write the plan
    reads the whole v2 code (SSH server, storage, DKIM, payment) and tries to break it. Launch only
    when all findings are fixed or rejected with reasons and documented in the repo.

Each phase: tests, `go vet`, staticcheck, govulncheck, race detector.

## 15. Open

- Whether iPhone shortcuts still show the output with exit status 1
- Whether Cake Wallet on the iPhone opens `monero:` links

## 16. What the review changed

| Finding | Change |
|---|---|
| Out-of-office replies and helpdesks would have confirmed other people's addresses (critical) | Subject code must match exactly, automatic mails rejected |
| An old signed mail plus an appended `To` would have been enough (critical) | exactly one header of each kind, only an aligned signature counts, `l=` forbidden |
| Microsoft does not sign `To`, Outlook users would have been locked out (blocking) | Check via subject instead of `To` |
| A third-party Monero node can fake payments (blocking) | two independent nodes must agree (own node rejected: too large) |
| The build order would have broken existing iPhones (blocking) | Create accounts via admin, old commands stay |
| The account marker in the alias linked aliases of an account | Marker removed, `off` via confirmed address |
| Old file versions on disk show what changed together | Write slots in place |
| Occupancy and revenue readable for disk thieves | deliberately accepted, full disk encryption rejected (too cumbersome) |
| Voucher and account in two files, crash in between | one file, one rename |
| Partial payments and price changes would have swallowed money | Package in the voucher, amount can be topped up, lower price applies |
| Payments with a lock time, double counting | only `unlock_time = 0`, once per transaction |
| The wallet learned when which voucher was redeemed | Query of all payments, filter in mailcover |
| One customer with a slow target MX would have blocked everyone | Limits per target address, per domain and shorter deadlines |
| Argon2id would have blown up memory under load | at most 2 at the same time, more RAM |
| Victims could do nothing | `abuse@` to admin, `stop-…@`, admin deletion |
| Link codes too short, no device management | 64 bits, `keys` and `revoke` |
| Voucher slots would have been full forever | Redemption period 90 days, free afterwards |
| More credit sold than slots available | Sum of outstanding credit in the header, `buy` refuses |
| SHA-1 in the default settings of the SSH library | all algorithms set explicitly |
| Spamhaus not free for paid services | no blocklists |
| Own DMARC check too large and error-prone | dropped, the target checks and rejects directly |
| Renaming whole files left old copies behind (round 2) | Write slots in place, with journal |
| Without a `To` check a signed mail could be redirected (round 2) | `To` must contain the token, signed if in `h=` |
| Delivery limits per domain could be bypassed with a few domains (round 2) | per MX IP, 16 in total, minimum speed |
| 90-day period with a coarse month allowed double redemption (round 2) | Period by block height, slot free only after 4 months, admin vouchers with expiry |
| Counting per transaction does not prevent the burning bug (round 2) | count per output key |
| Hashes of device keys linked devices (round 2) | random labels |
| Secrets could have ended up in the Ignition file (round 2) | only after boot onto the encrypted disk |
| The capacity limit would have rejected paid vouchers (round 2) | Sales up to 80 %, redemption always |
| `ssh mailcover.de` collides with the website | SSH on `ssh.mailcover.de` |
| A wallet on tmpfs would have read for hours after every restart | Cache on the encrypted disk |
| Port 2222 blocked by SELinux | CIL module |
| RSA from 3072 would have locked out common keys | RSA from 2048, ECDSA P-256 allowed |
| From 54 vouchers per month, redemption would have failed at the journal (round 3) | release at most 16 slots per operation, migration in steps |
| Two vouchers with the same payment ID would have counted a payment twice (round 3) | the payment ID is also recorded as used |
| A package without a price could be redeemed without payment (round 3) | Price 0 means: not for sale |
| Admin vouchers had four spellings (round 3) | only the canonical Base32 form, at most 90 days |
| A revoked device kept the pull key (round 3) | `revoke` removes it, mail waits at the sender until `pullkey` |
| `pull` loaded a whole mailbox into memory (round 3) | one mail after another, one fetch per mailbox, 4 in total |
| DKIM folding quadratic, journal of another process not replayed (round 3) | linear, check journal before every operation |
| Upper and lower case bypassed limits, stop mail reusable for someone else's alias (round 3) | Address canonical, alias in the stop subject |
| MX and MTA-STS could point to internal addresses (round 3) | only public addresses, policy strictly per RFC 8461 |
| `sync` deleted before fsync, loop without progress (round 3) | fsync first, then ack; stop without progress |
| Services also ran without a firewall (round 3) | `Requires=nftables.service` |
| Pull could go over 512 MiB (round 4) | Memory for pull counted twice, budget 160 MiB, 2 fetches at the same time |
| revoke and pullkey at the same time: the old key could remain (round 4) | Mailbox always from a fresh account, under lock; device checked within the operation |
| 250 before fsync of the directory, sync client with a fixed temporary name (round 4) | An error on directory fsync means 4xx, unique names, new directories synced |
| Sweep could lock a mailbox permanently (round 4) | States stay, only recounted, reserved mails count too |
| An error on reload left RAM with discarded changes (round 4) | The file is then considered stale, the next operation loads first; half journals are deleted |
| Address filter and MTA-STS too lax (round 4) | all IANA special-purpose ranges, empty `mx` and overly long policy rejected |
| Updater: tag name only in the ref, abort between swap and check (round 4) | Name from the signed object, lock, `pending` with a rollback path, also for containers |
| Waiting for the slot per target address and the hourly counter per target address told a sender with two aliases whether they have the same target | Deliveries to the same target run at the same time; only limits per alias, per MX IP, per sender IP and in total remain |
| API (round 5): a few IPs could hold all connections; HTTP/2 streams passed the limits in parallel | 2,048 connections, 5 s idle, every request counted, HTTP/1.1 only, check and count under one lock |
| API: a disk that refuses the certificate would have ordered a new one every few minutes | use first, then save; errors to the journal |
| API: the token told the length of its address; a revoke during Argon2id did not stop the request | padded to one length; token checked again in the transaction |
| API: refused requests used up the 20 aliases a day; the lockout after wrong tokens hit whole NATs | only made aliases count, separate 60 a day; lockout at 200 |
| API: Bitwarden showed errors twice and the web vault cannot reach other servers | one error field per format; documented which Bitwarden apps work |
| Pull push: a token stored in the clear on the pull disk would link a mailbox to an Apple device | sealed with a key from the database key, bound to the mailbox directory and the pull key |

## 17. Pull

For everyone to whom even forwarding is too much: no target, no address at the provider, no
plaintext on disk. The server sees the mail only in memory while it encrypts it.

**Flow**

```
ssh ssh.mailcover.de buy pull          voucher p-…, 0.09 XMR (30 €), one year, 20 aliases
ssh ssh.mailcover.de redeem p-…        account is created, the key of this session becomes the pull key
ssh ssh.mailcover.de new --pull        pull alias, costs one point
mailcover sync ~/Mail                  fetch, decrypt locally, into the Maildir, delete on the server
```

It also works raw without our program: `ssh … pull` returns a tar with `<id>.age`, decrypt with
`age -d -i ~/.ssh/mailcover`, delete with `ssh … ack <id> …`.

**Technology**

- Pull alias: the same alias record, target `pull:<mailbox>`. The mailbox is a random-looking ID derived from
  the account ID. With a known alias and the file, one learns only this ID, neither key nor account.
- Encryption: age v1 with an `ssh-ed25519` recipient (X25519 from the Ed25519 key, ChaCha20-Poly1305,
  64 KiB chunks). Own implementation in `internal/agecrypt`, only `x/crypto`; tested against filippo.io/age in both directions.
  The `X-Mailcover-Alias` header is encrypted along with it.
- Mailbox: directory `HMAC(dk, mailbox)`, containing `until` (paid until), `key` (public pull key)
  and `<random id>.age`. `until` and `key` follow the account on every redemption and every command. Written
  via a temporary file and rename, never half.
- **Against spamming the pull disk full** (all rejections temporary, 4xx, the sender tries again later):
  - At most 200 MB per mailbox.
  - Every paid mailbox has 30 MB guaranteed, enough for one full-size mail (25 MB). Beyond that it grows
    only from the shared remainder, and only as long as all other paid mailboxes keep their 30 MB
    free. Anyone who floods many mailboxes fills at most the remainder, no other mailbox drops below its floor.
  - Capacity: disk size minus 2 GB that always stay free. With 20 GB, about 18 GB.
  - Pull is only sold as long as all guaranteed floors together take up at most half of the capacity
    (with 20 GB, about 300 mailboxes). The other half is the shared buffer. More customers: enlarge the disk.
  - Per sender IP (IPv6 per /64) at most 100 MB of pull mail per hour. As with forwarding, at most 50 mails
    per alias and hour.
  - The state is tracked in memory and re-read from disk at startup and every 10 minutes.
- Expired or never paid: 550, as for unknown. After 72 h the server deletes every mail, fetched or not.
  Mailboxes are deleted completely 30 days after expiry.
- Pull disk: a separate virtual disk (scsi1, `backup=0`), otherwise ciphertext would sit in the PBS backup for 7 days.
- Account record: `PullUntil` (day), `PullKey` (32 B) and the label of the device it belongs to, in the previously
  free remainder; old records can still be read. Then 1 byte: which labels carry the slot of their key
  record (section 10).
- Every device of the account can fetch and delete, only the pull key can decrypt. Anyone who wants to read on several
  computers copies this key. `pullkey` makes the current device the pull key
  (applies to new mail). `revoke` of the device with the pull key removes it: new mail then gets
  450 and waits at the sender until a device runs `pullkey`.
- `pull` delivers everything waiting as a tar, one mail after another from disk. One fetch runs per mailbox,
  two in total (memory). Anyone who accepts nothing for one minute loses the connection and thus
  their slot; after 10 minutes every fetch ends. `mailcover sync` only acknowledges after fsync of the file and the directory.
- Pull needs an Ed25519 key. RSA and ECDSA get a clear message on redemption, before the
  payment is checked; the voucher stays valid.

**What remains visible:** the number of pull mailboxes, their duration, the number and size of waiting mails and
their arrival time, and that an account fetches at a certain time. Anyone who has the disk sees in the directory
the public pull key; with the public SSH key of a suspect they can thus check
whether that person's mailbox is among them. Content, sender and subject they do not see.

**In the iOS app.** A Pull tab: buy a year (Apple, non-renewing subscription `<bundle ID>.pull1y`, 34.99 €), make pull
aliases, read the mail. The phone's key is Ed25519, so it can be the pull key. The app runs `pull` itself, decrypts
with its own age implementation (CryptoKit, tested against files written by `internal/agecrypt`), stores the mail in
the app group (excluded from backups, protection until first unlock) and sends `ack` only after the file is on disk.
Only the device that holds the pull key fetches: another device would take mail off the server it cannot open.
HTML mail is shown with JavaScript off and every request blocked, so tracking pixels and remote images never load.

**Notifications (opt-in).** The app sends `push <device token>` (`sandbox` for builds from Xcode). Only the device
that holds the pull key may register. The token is stored as a file `push` in the mailbox directory, sealed with
XChaCha20-Poly1305 under a key derived from the database key, the directory name as associated data, together with
the pull key it was registered for. A new pull key (`pullkey`, `revoke`) deletes it; `push off`, expiry and Apple's
"unregistered" do too. When a mail is stored, the server sends Apple one fixed payload, `{"aps":{"alert":{"title":
"mailcover","body":"New mail"},"mutable-content":1}}`, at most one per mailbox every 10 seconds (a mail inside the
window is announced at its end), collapse ID `pull`, expiry 24 h. Nothing about the mail goes along. On the phone a
notification service extension fetches and decrypts the waiting mail within its 30 seconds and, if the person chose
so, puts sender and subject into the notification; otherwise it stays "New mail". The APNs key (.p8) lies in the data
directory, set up in docs/operations.md. Without it the server runs without push.

What notifications add for an observer: Apple learns that our server woke a device at a time, and holds the device's
token, which Apple can tie to an Apple ID. With Apple's records and a subpoena, the arrival times of one person's
pull mail could be linked to that person. Whoever has the pull disk and the database key also gets the token. That
is the price of an immediate notification, which is why it is off until the person turns it on, and why the payload
carries nothing.

**Later:** IMAP server in the client (`mailcover sync --imap`), so that mail programs read directly. Until then:
Maildir, which mutt, aerc, neomutt and Dovecot read locally.

## 18. API for password managers

Bitwarden (and Vaultwarden, which uses the same apps) generates usernames with alias services and can point two of
them, addy.io and SimpleLogin, at a self-hosted server. mailcover answers both request formats. Nothing else in the
API exists: no login, no list, no delete.

It works in the browser extensions, the desktop app and the mobile apps. **Not in the web vault at
vault.bitwarden.com**: its Content-Security-Policy lets the page connect only to the real addy.io and SimpleLogin
servers, so the browser blocks the request before it is sent. A self-hosted Vaultwarden web vault works once its
admin adds `https://api.mailcover.de` to `ALLOWED_CONNECT_SRC`.

**Flow**

```
ssh ssh.mailcover.de token you@gmail.com     token mct1_… on stdout, shown once; the address must be confirmed
Bitwarden: Generator > Username > Forwarded email alias > addy.io
           API key = the token, Email domain = mailcover.de, Server URL = https://api.mailcover.de
ssh ssh.mailcover.de keys | revoke <n>        the token is listed as a device and goes like one
```

| Format | Request | Answer |
|---|---|---|
| addy.io | `POST /api/v1/aliases`, `Authorization: Bearer <token>` | `201 {"data":{"email":"…@mailcover.de",…}}` |
| SimpleLogin | `POST /api/alias/random/new`, `Authentication: <token>` | `201 {"alias":"…@mailcover.de"}` |

Errors carry the text in `message` (addy.io) or `error` (SimpleLogin), never both: Bitwarden joins both and would
show the text twice. 401 wrong token, 402 no credits, 403 address no longer confirmed, 429 limit, 503 no free slot.
Repeated slashes in the path are folded, because a server URL with a trailing slash yields `//api/…` and the
clients do not follow redirects.

**Token**

- `token = "mct1_" ‖ base64url(secret(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(HKDF(dk, "token-address"), length(1) ‖ address ‖ zeros up to 255, AD = record id))`.
  Every token has the same length (441 characters), so it does not tell the length of its address either.
- The record is an ordinary key record (section 5.3), derived from `string("mailcover-api-token") ‖ secret` in SSH
  wire format, a type no SSH key has. On disk it cannot be told apart from a device.
- The account record marks which labels are tokens (one byte after the label slots; older records read as none).
  A token takes one of the 5 device slots, is listed by `keys` as `(API token)` and removed by `revoke`, record and
  all. The last SSH key cannot be revoked; tokens always can. A token cannot issue link codes.
- The address travels in the token, sealed with a key from `dk`: the server stores it nowhere, and whoever holds only
  the token cannot read it. The alias is made by the same `NewForAccount` as over SSH: the address must still be
  confirmed (`forget` stops every token for it, until it is confirmed again), one credit, 20 new aliases a day per
  account, counted together with both SSH listeners. Only successful creations count toward the 20. Separate attempt limits for SSH and HTTPS
  bound Argon2id work without letting failed API requests exhaust the SSH attempt budget.
- The token is checked twice: before Argon2id, and again inside the transaction that makes the alias, so a `revoke`
  that lands meanwhile still stops it. Cancellation is checked after hashing
  and again after acquiring the transaction locks, before spending a credit. The issuing SSH device must still
  be present in the account when a new token is created.

**Server**

- Go `net/http` with TLS 1.2+, HTTP/1.1 only (no parallel streams to get around the limits), header and body
  limits (16 KB), timeouts, the error log switched off (it would name client addresses). The request body and the
  query string are discarded unparsed: the server does not learn for which website an alias is.
- Every request counts against the per-IP limit, also `GET /`, 404 and preflights. Check and count happen under one
  lock, so parallel requests cannot all pass before any of them is counted.
- CORS: `Access-Control-Allow-Origin: *`. The token travels in a header, never in a cookie, so a foreign web page
  gains nothing from the browser of a user. Preflights are answered for the two paths.
- Only the configured host name gets a certificate and an answer (421 otherwise).
- Certificate: own small ACME client on `golang.org/x/crypto/acme` (autocert would add `golang.org/x/net`). Account key
  and certificate in `acme/<SHA-256 of directory URL>/` in the data directory, 0600. Renewed when a third of its lifetime is left, checked every
  hour, failures retried after 2 minutes, doubling up to 1 hour (Let's Encrypt allows 5 failed validations per hour).
  A new certificate is used before it is saved, so a disk that refuses does not turn into an order every few minutes.
  ACME failures go to the journal (they name the host and the CA, never a client). Tested against Pebble
  (`MAILCOVER_PEBBLE`, see `internal/api/certs_pebble_test.go`).
- Not behind Cloudflare: a proxy would see every token and every new alias.
- `MAILCOVER_API_LISTEN` (`:443`) switches it on, `MAILCOVER_API_HOST` (default `api.<domain>`) names it, the DNS
  record is not proxied. Without it, `token` answers that tokens are not available.

**Other password managers** (as of 2026-12): as far as we know, only Bitwarden lets the user name the server of an
alias service. 1Password works with Fastmail, Proton Pass with its own SimpleLogin; neither takes another server.
For those and all others, the iOS app, its widget or `ssh … new` makes the alias, and it is pasted into the login.
