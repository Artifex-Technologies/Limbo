# Sample runs: analysing one hostile file in a sealed guest

For Heimdall's quarantine (Heimdall's docs/IMMUNITY.md): a file ClamAV does not know is taken apart inside a throwaway guest, never on
the host, so a parser bug in the analysis tools (radare2, Ghidra, binutils) exploited by a crafted file stays inside that guest.

## How

- Root only: the admin socket (`POST /v1/sample-runs`, then `GET /v1/runs/{id}`), or `sudo limbo analyze FILE [COMMAND]`.
- The file is put in Limbo's inbox (`/var/lib/limbo/inbox`, root-only) and named there (a plain name; links are refused). Limbo
  reads it (at most 64 MiB), sends it into the guest on the ssh connection's input and stores it read-only as `~/sample/sample`. It
  is never made executable. The command runs from that folder with `LIMBO_SAMPLE_DIR` set to it.
- Only a **sealed** profile takes samples: `allow_sample: true`, network `none` or `sinkhole` (no route out either way), no sudo,
  no shared folder (`exchange_dir`), no host devices. Checked at every start. Example: `examples/malware-analysis.json` (the
  decompile image: radare2, Ghidra, YARA-X's `yr`), in mode `sinkhole` since 2026-11-18: a call-home from the sample, or from an analysis
  tool a crafted file has taken over, lands in the sinkhole's log (docs/SINKHOLE.md) and in the run's result, and `limbo analyze`
  prints it after the output. Running the sample itself is in scope since 2026-11-18 (`examples/app-vetting.json`).
- The sample's SHA-256 and size are in the audit log (`run.start`), like a bundle's.
- The default command is the image's `limbo-decompile triage` and `functions`: file type, hashes, imports, sections, strings, YARA
  matches (YARA-X's `yr` since 2026-11-18; the image installs it from Labyrinth's package repository, Sarina's
  `packaging/limbo/decompile/README.md`), and the function list. Output is capped at the profile's limit and is untrusted (it
  comes from a hostile file).
- Suggested ATT&CK techniques: names in the output that are typical of a technique (imports such as `CreateRemoteThread`
  or `ptrace`, a `CurrentVersion\Run` key; the table is `rust/limbo/src/attackhints.rs`) give a line each after the
  output of `limbo analyze` ("suggested: T1055 Process Injection (seen: CreateRemoteThread)"), and their IDs go into the
  run's `run.end` event (`suggested`), which `limbo report` shows. A name in the output says the file mentions it, not that
  it uses it, and a hostile file can plant names: these are leads for a person, not findings. Names nearly every Windows
  program imports (`IsDebuggerPresent`, `GetProcAddress`) are left out of the table.

## Its traffic as a file (2026-12-29)

`sudo limbo analyze --pcap OUT FILE [COMMAND]` (or `"capture": true` in `POST /v1/sample-runs`) keeps what went over the
guest's network as a pcap file that Wireshark opens. The sinkhole's log says what a sample asked for; the file has the packets.

- `limbo serve` listens on the guest's own bridge, from before the guest starts until it is gone. Listening opens no way out:
  the table and the isolated network are the same with and without it, and `scripts/netns-sinkhole.sh` runs with it on.
- Packets are recorded as the guest sent them, before its table turns them to the sinkhole, so they carry the address it wanted.
  What the table refuses (ICMP, other protocols, everything in mode `none`) is in the file too.
- Limbo's own ssh connection into the guest, which carries the sample, is left out: TCP between the gateway's address and port 22
  of the guest. Whatever the guest itself might send that way, from its port 22 to the gateway, is left out with it.
- The largest size is 64 MiB. Then the recording stops, the run goes on, and the event `capture.capped`, the run's result
  (`"ended": "limit"`) and `limbo analyze` say so.
- The file is root's, `/var/lib/limbo/state/captures/<run>.pcap`; the newest 16 stay, and each removal is an event. Its SHA-256 is
  in the audit log (`capture.stop`), in the result (`capture`) and in `limbo report`. `--pcap` copies it to `OUT`, a new file that
  belongs to the person who ran sudo, and checks the copy against that hash.
- **The content is the guest's, untrusted.** Limbo writes the packets down without reading them, and never reads the file again.
  Wireshark's parsers have had bugs that a crafted packet can use: open the file as a normal user, or in a guest.
- Checksums of packets from the host can show as wrong in Wireshark, because the kernel leaves them to a network card that is not there.

Why not the decompile profile's shared folder: a virtiofs share is writable by the guest into a host directory and has not been
exercised (ARCHITECTURE.md, known weaknesses). A sample run needs no share at all.

## Containment

While Heimdall's lock (`/etc/heimdall/contained`) exists, runs on the agent socket (Sarina's agents and validation runs) are refused
with the code `contained`, and `POST /v1/agent-runs/stop` (admin) ends the ones running: Heimdall calls it when it contains Sarina.
Sample runs for Heimdall go on.
