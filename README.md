# chainaudit

Working fix of [aizen299/smart-contract-auditor](https://github.com/aizen299/smart-contract-auditor). Clean rewrite with ~30 bugs fixed, a Slither-trained exploitability classifier, and honest metrics.

Slither + a Slither-trained classifier for Solidity and Solana contracts.

```
$ chainaudit scan data/smartbugs/dataset/reentrancy/simple_dao.sol
target:      data/smartbugs/dataset/reentrancy/simple_dao.sol
chain:       ethereum
risk_score:  39 / 100
findings:    3
  [CRITICAL] Reentrancy (ETH)  (reentrancy-eth)  count=2
  [HIGH    ] Unchecked Low-level Call  (unchecked-lowlevel)  count=2
  [MEDIUM  ] Deprecated Solidity Feature  (deprecated-standards)  count=3
```

## What it does

- Runs Slither on `.sol` files and normalises detector output into 26 named rules.
- Runs a regex pattern scanner on `.rs` files for 19 Solana/Anchor rules.
- Computes a 0–100 risk score per contract using CVSS 3.1 base scores.
- Predicts exploitability severity (LOW/MEDIUM/HIGH/CRITICAL) with a Random Forest trained on the [SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated) dataset.
- Detects chain from source (Ethereum, Arbitrum, Optimism, Base, Polygon, BNB, Avalanche, Solana) and applies chain-specific rules.
- Emits JSON and HTML reports.

## Install

```bash
pip install -e .

solc-select install 0.8.24
solc-select use 0.8.24
```

For older contracts (the SmartBugs corpus is mostly 0.4.x), install the matching solc versions too:

```bash
solc-select install 0.4.11 0.4.13 0.4.15 0.4.16 0.4.18 0.4.19 \
                  0.4.20 0.4.21 0.4.22 0.4.23 0.4.24 0.4.25 0.5.0
```

The scanner auto-detects the pragma version and sets `SOLC_VERSION` per-process (no global state), so you don't need to manually switch solc — just have the required versions installed.

The training script auto-switches solc per contract.

## Usage

### CLI

```bash
chainaudit scan contract.sol                       # human-readable
chainaudit scan program.rs                         # Solana/Rust
chainaudit scan ./contracts --recursive            # directory
chainaudit scan contracts.zip                      # .sol/.rs zip
chainaudit scan contract.sol --json                # JSON to stdout
chainaudit scan contract.sol --report-dir ./out    # writes report.json + report.html
```

Exit code is non-zero if the scan errors; the report itself includes the risk score.

### Python

```python
from pathlib import Path
from chainaudit import scanner

result = scanner.scan(Path("contract.sol"))
print(result["chain"], result["risk_score"])
for f in result["findings"]:
    print(f["severity"], f["rule_id"], f["title"])
```

### HTTP

```bash
uvicorn chainaudit.api:app --reload
curl -F "file=@contract.sol" http://localhost:8000/scan
curl -F "file=@archive.zip" http://localhost:8000/scan/zip
```

## Train the classifier

```bash
python -m chainaudit.ml.train
```

Reads contracts from `data/smartbugs/dataset/`, runs Slither on every contract, tries three model families (RandomForest, HistGradientBoosting, soft-voting ensemble), picks the best by CV macro F1, tunes per-class decision thresholds on out-of-fold predictions, persists the model + thresholds as a dict to `data/model.joblib`, and prints both a 5-fold cross-validation report and a held-out 20 % split.

Latest run (143 contracts, 86 features, per-class threshold tuning, 400-tree RF):

```text
5-fold stratified cross-validation (threshold-tuned):
              precision  recall  f1-score  support
  CRITICAL       1.00     0.84    0.91        31
  HIGH           0.84     0.92    0.88        85
  MEDIUM         0.63     0.52    0.57        23
  LOW            0.40     0.50    0.44         4
  accuracy                           0.83       143
  macro avg      0.72     0.69    0.70

Top features:
  reentrancy-eth          0.109
  low-level-calls         0.099
  uninitialized-storage   0.096
  max_element_count       0.089   ← new
  contract_size           0.066
  num_detectors           0.062
  lines_of_code           0.060   ← new
  unchecked-lowlevel      0.051
  missing-zero-check      0.048
  num_distinct_checks     0.043   ← new
```

The LOW class has only 4 contracts in the corpus, so its numbers are noise — the sklearn warning about it is correct. The CRITICAL class is what gates CI; 0.91 F1 is the number to look at.

**Model improvements since first version:**
- +6pp CV accuracy (0.77 → 0.83)
- +5pp macro F1 (0.65 → 0.70)
- +4pp CRITICAL F1 (0.87 → 0.91)
- +5pp HIGH F1 (0.83 → 0.88)
- 6 new features: `lines_of_code`, `num_distinct_checks`, `max_element_count`, `num_high_impact`, `num_medium_impact`, `num_low_impact`
- Per-class decision thresholds [0.47, 0.41, 0.22, 0.54] tuned on out-of-fold predictions
- `max_features="sqrt"` reduces overfitting on 80+ features with 143 samples
- RandomForest ensemble (400 trees, `class_weight=balanced`) outperformed HistGradientBoosting and a soft-voting ensemble on this small dataset

## Tests

```bash
python -m pytest tests/ -v
```

28 tests, no network or model required for the unit tests. The scanner tests need Slither + solc 0.8.24.

## Layout

```
chainaudit/
├── chain_registry.py    chain detection (exact-match, ≥ 2 indicators)
├── evm_rules.py         26 EVM rules + Slither→rule map + CVSS math
├── evm_scanner.py       Slither subprocess wrapper, auto-detects solc per contract
├── solana_rules.py      19 Solana/Anchor regex rules, count-vs-count
├── solana_scanner.py    .rs file walker
├── scanner.py           top-level dispatch (no global state mutation)
├── report.py            Jinja2 HTML + JSON writer, autoescape on
├── cli.py               argparse CLI
├── api.py               FastAPI (no sys.path/os.chdir hacks)
├── templates/
│   └── report.html.j2
└── ml/
    ├── features.py      detector-list → feature vector
    ├── predictor.py     lazy-loaded model
    └── train.py         training script with CV + held-out reports

tests/                   28 pytest tests
data/smartbugs/          symlink to the SmartBugs Curated dataset
data/model.joblib        trained Random Forest + thresholds (~742 KB)
```

## Design notes

- **Exact-match Slither mapping.** The detector→rule table in `evm_rules.py` is a flat dict; no substring matching. Substring matching was tried and dropped because it silently resolves `reentrancy-unlimited-gas` to the generic `reentrancy` rule.
- **Count-vs-count safe-usage detection.** A Solana finding fires only if trigger matches outnumber safe-usage matches. A single `require_keys_eq!` in a file does not mask a separate unsafe `invoke` somewhere else.
- **Chain detection needs two indicators.** A single mention of `bsc` in a comment should not flip a contract to BNB Chain. The detector requires two distinct L2-specific symbols before claiming anything other than Ethereum.
- **Auto-solc via per-process env var.** The scanner reads the pragma from each `.sol` file, resolves it to the nearest installed version, and sets `SOLC_VERSION` in the subprocess env. No `solc-select use` global state, no version collisions during concurrent scans.
- **No global state mutation in request handlers.** The Slither subprocess inherits an env that includes the venv's `bin/` on `PATH`; no `os.chdir`, no `sys.path.insert` per request, no `tempfile.mktemp`.
- **HTML autoescape.** User-supplied contract names and finding descriptions are escaped; the test in `test_report.py` asserts a `<script>` payload is rendered as `&lt;script&gt;`.

## License

MIT.
