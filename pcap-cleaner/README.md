# pcap-cleaner

Streaming 802.11 pcapng cleaner/mutator with a YAML rule DSL.

## Usage

```bash
pcap-cleaner [OPTIONS]
```

| Flag | Description |
|---|---|
| `-i`, `--input <FILE>` | Input pcapng file (reads from **stdin** if omitted) |
| `-o`, `--output <FILE>` | Output pcapng file (writes to **stdout** if omitted) |
| `-r`, `--rules <FILE>` | YAML rules file |
| `--rule <INLINE_YAML>` | Inline rule as a one-line YAML object (may be repeated) |
| `-v`, `--verbose` | Increase log verbosity (`-v` = info, `-vv` = debug); logs go to **stderr** |
| `--version` | Print version information |
| `-h`, `--help` | Print help information |

> **Piping:** Because `-i` and `-o` default to stdin/stdout, you can use `pcap-cleaner` in shell pipelines:
>
> ```bash
> cat input.pcapng | pcap-cleaner -r rules.yaml > output.pcapng
> ```

---

## Rules

Each rule has:

- **`weight`** — priority (lower number = higher priority).
- **`match`** — predicate fields combined with AND semantics. An empty `match: {}` matches every packet.
- **`actions`** — ordered list of actions to execute on match. Must be non-empty.
- **`name`** *(optional)* — human label for logging.

### Match Fields

| Field | Description |
|---|---|
| `bssid` | AP MAC address (resolved via ToDS/FromDS bits) |
| `sa` | Source Address (logical) |
| `da` | Destination Address (logical) |
| `ta` | Transmitter Address (physical) |
| `ra` | Receiver Address (physical) |
| `any_addr` | Matches if MAC appears in ANY Addr1–Addr4 field |
| `ssid` | SSID information element (management frames only) |
| `eapol` | EAPOL-Key message state (`m1`, `m2`, `m3`, `m4`, or `any`) |

### Action Types

| Action | Fields | Description |
|---|---|---|
| `drop` | — | Drop the packet; short-circuits further evaluation |
| `rewrite_mac` | `target`, `value` | Overwrite a logical MAC field (`bssid`, `sa`, `da`, `ta`, `ra`) |
| `rewrite_ssid` | `value` | Replace the SSID IE (max 32 bytes) |

---

## YAML Rules File

Create a YAML file with a top-level `rules:` key containing a list of rules:

```yaml
rules:
  - name: drop-rogue-ap
    weight: 10
    match:
      bssid: "aa:bb:cc:dd:ee:ff"
    actions:
      - { type: drop }

  - name: drop-by-ssid
    weight: 20
    match:
      ssid: "UnwantedNetwork"
    actions:
      - { type: drop }

  - name: anonymize-client
    weight: 30
    match:
      any_addr: "aa:bb:cc:dd:ee:ff"
    actions:
      - { type: rewrite_mac, target: sa, value: "02:00:00:00:00:01" }
      - { type: rewrite_ssid, value: "redacted" }
```

Run with:

```bash
pcap-cleaner -vv -i input.pcapng -o output.pcapng -r rules.yaml
```

### Combining match fields (AND semantics)

All specified fields must match for the rule to trigger:

```yaml
rules:
  - weight: 10
    match:
      bssid: "aa:bb:cc:dd:ee:ff"
      ssid: "MyNetwork"
    actions:
      - { type: drop }
```

---

## Inline Rules (`--rule`)

Pass rules directly on the command line as one-line YAML objects. Use `--rule` once per rule:

```bash
pcap-cleaner -vv \
  -i input.pcapng \
  -o output.pcapng \
  --rule '{weight: 0, match: {bssid: "aa:bb:cc:dd:ee:ff"}, actions: [{type: drop}]}'
```

### Multiple inline rules

```bash
pcap-cleaner -vv \
  -i input.pcapng \
  -o output.pcapng \
  --rule '{weight: 0, match: {bssid: "aa:bb:cc:dd:ee:ff"}, actions: [{type: drop}]}' \
  --rule '{weight: 0, match: {bssid: "bb:cc:dd:ee:ff:aa"}, actions: [{type: drop}]}' \
  --rule '{weight: 0, match: {ssid: "UnwantedNetwork"}, actions: [{type: drop}]}'
```

> **Note:** The `weight` field is **required** in the YAML object, but for inline rules its value is ignored — weights are auto-assigned (starting from `max(file_weight) + 1`). The first `--rule` gets the lowest auto-weight (highest priority). Use a YAML file (`-r`) if you need explicit weight control.

### Mixing file and inline rules

You can combine `-r` and `--rule`. File rules are loaded first with their explicit weights; inline rules are appended after with auto-assigned weights:

```bash
pcap-cleaner -vv \
  -i input.pcapng \
  -o output.pcapng \
  -r rules.yaml \
  --rule '{weight: 0, match: {bssid: "de:ad:be:ef:00:01"}, actions: [{type: drop}]}'
```

---

## Shell Quoting Tips

- Use **single quotes** `'...'` around each inline YAML string to prevent shell interpretation of `{`, `}`, `:`, etc.
- Avoid copy-pasting from rich-text editors — curly quotes (`'` `"`) will cause parse errors.
- Ensure the YAML is valid — every `{` needs a matching `}`.
