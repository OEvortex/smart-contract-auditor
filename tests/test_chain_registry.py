"""Tests for chain detection."""

from chainaudit import chain_registry


def test_default_is_ethereum():
    assert chain_registry.detect("") == "ethereum"
    assert chain_registry.detect("contract Foo {}") == "ethereum"


def test_ethereum_with_l1_features():
    src = "import '@openzeppelin/contracts/token/ERC20/ERC20.sol'; contract Foo is ERC20 {}"
    assert chain_registry.detect(src) == "ethereum"


def test_arbitrum_needs_two_indicators():
    # A single mention of "ArbSys" is not enough.
    assert chain_registry.detect("contract Foo { ArbSys sys; }") == "ethereum"
    # Two or more → arbitrum.
    src = """
    import 'arb-bridge-eth/contracts/bridge/ArbSys.sol';
    contract Foo { ArbSys constant sys = ArbSys(address(100)); }
    """
    assert chain_registry.detect(src) == "arbitrum"


def test_optimism_needs_two_indicators():
    assert chain_registry.detect("contract Foo { L2CrossDomainMessenger m; }") == "ethereum"
    src = """
    contract Foo {
        L2CrossDomainMessenger m;
        function x() public { m.xDomainMessageSender(); }
    }
    """
    assert chain_registry.detect(src) == "optimism"


def test_solana_two_indicators():
    assert chain_registry.detect("use anchor_lang::prelude::*;") == "ethereum"
    src = """
    use anchor_lang::prelude::*;
    use solana_program::program::invoke;
    declare_id!("11111111111111111111111111111111");
    """
    assert chain_registry.detect(src) == "solana"


def test_from_path_extension():
    from pathlib import Path
    # .rs always → solana (without reading the file).
    fake = Path("nope.rs")
    assert chain_registry.from_path(fake) == "solana"
