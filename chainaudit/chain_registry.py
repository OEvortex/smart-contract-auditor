"""Supported chains and source-based chain detection."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Chain:
    name: str
    chain_type: str
    chain_id: int | None
    display: str
    indicators: tuple[str, ...]


CHAINS: dict[str, Chain] = {
    "ethereum": Chain("ethereum", "evm", 1, "Ethereum", ()),
    "arbitrum": Chain(
        "arbitrum", "evm", 42161, "Arbitrum",
        ("ArbSys", "ArbGasInfo", "ArbRetryableTx", "AddressAliasHelper",
         "IInbox", "IBridge", "arb-bridge", "nitro-contracts"),
    ),
    "optimism": Chain(
        "optimism", "evm", 10, "Optimism",
        ("L2CrossDomainMessenger", "OptimismPortal", "xDomainMessageSender", "L1Block"),
    ),
    "base": Chain(
        "base", "evm", 8453, "Base",
        ("BaseFeeVault", "SequencerFeeVault", "L2OutputOracle"),
    ),
    "polygon": Chain(
        "polygon", "evm", 137, "Polygon",
        ("FxRoot", "FxChild", "PolygonZkEVMBridge"),
    ),
    "bnb": Chain(
        "bnb", "evm", 56, "BNB Chain",
        ("BSCValidatorSet", "IStaking", "CandidateAddr"),
    ),
    "avalanche": Chain(
        "avalanche", "evm", 43114, "Avalanche",
        ("IAllowList", "NativeMinter"),
    ),
    "solana": Chain(
        "solana", "solana", None, "Solana",
        ("anchor_lang", "solana_program", "declare_id", "AccountInfo", "ProgramResult"),
    ),
}


def detect(source: str) -> str:
    """Return the most specific chain whose indicators appear in source.

    Requires at least two indicator matches (or any non-ethereum indicator
    pair) before claiming a non-ethereum chain. A single generic word in a
    comment should not flip the verdict.
    """
    if not source:
        return "ethereum"

    haystack = source

    non_evm_hits = sum(1 for ind in CHAINS["solana"].indicators if ind in haystack)
    if non_evm_hits >= 2:
        return "solana"

    candidates = ["arbitrum", "optimism", "base", "polygon", "bnb", "avalanche"]
    best: tuple[int, str] | None = None
    for name in candidates:
        hits = sum(1 for ind in CHAINS[name].indicators if ind in haystack)
        if hits >= 2 and (best is None or hits > best[0]):
            best = (hits, name)
    if best is not None:
        return best[1]
    return "ethereum"


def from_path(path: Path) -> str:
    """Pick chain from a file path. Reads source for .sol, returns 'solana' for .rs."""
    if path.suffix == ".rs":
        return "solana"
    if path.suffix == ".sol" and path.is_file():
        try:
            return detect(path.read_text(errors="ignore"))
        except OSError:
            return "ethereum"
    return "ethereum"


def is_solana(name: str) -> bool:
    return name == "solana"
