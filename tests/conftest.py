"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest


REENTRANCY_SRC = """\
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }
}
"""

TX_ORIGIN_SRC = """\
pragma solidity ^0.8.0;
contract W {
    address public owner;
    constructor() { owner = msg.sender; }
    function admin() external {
        require(tx.origin == owner);
    }
}
"""

CLEAN_SOL = """\
pragma solidity ^0.8.0;
contract Clean {
    uint256 public x;
    function set(uint256 v) external { x = v; }
}
"""

SOLANA_VULN = """\
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");
#[program]
pub mod bad {
    use super::*;
    pub fn init(ctx: Context<Init>) -> Result<()> {
        ctx.accounts.vault.authority = ctx.accounts.authority.key();
        ctx.accounts.vault.balance = ctx.accounts.vault.balance + 1;
        invoke(
            &spl_token::instruction::transfer(
                ctx.accounts.token_program.key(),
                ctx.accounts.src.key(),
                ctx.accounts.dst.key(),
                &[],
                1,
            )?,
            &[],
        )?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Init<'info> {
    pub authority: AccountInfo<'info>,
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub token_program: AccountInfo<'info>,
    pub src: AccountInfo<'info>,
    pub dst: AccountInfo<'info>,
}
#[account]
pub struct Vault { pub authority: Pubkey, pub balance: u64 }
"""

SOLANA_SAFE = """\
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");
#[program]
pub mod good {
    use super::*;
    pub fn init(ctx: Context<Init>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_add(amount).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Init<'info> {
    pub authority: Signer<'info>,
    #[account(init, payer = authority, space = 8 + 32)]
    pub vault: Account<'info, Vault>,
    #[account(address = anchor_spl::token::ID)]
    pub token_program: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}
#[account]
pub struct Vault { pub balance: u64 }
"""


@pytest.fixture
def reentrancy_sol(tmp_path: Path) -> Path:
    p = tmp_path / "Reentrancy.sol"
    p.write_text(REENTRANCY_SRC)
    return p


@pytest.fixture
def tx_origin_sol(tmp_path: Path) -> Path:
    p = tmp_path / "TxOrigin.sol"
    p.write_text(TX_ORIGIN_SRC)
    return p


@pytest.fixture
def clean_sol(tmp_path: Path) -> Path:
    p = tmp_path / "Clean.sol"
    p.write_text(CLEAN_SOL)
    return p


@pytest.fixture
def solana_vuln(tmp_path: Path) -> Path:
    p = tmp_path / "vuln.rs"
    p.write_text(SOLANA_VULN)
    return p


@pytest.fixture
def solana_safe(tmp_path: Path) -> Path:
    p = tmp_path / "good.rs"
    p.write_text(SOLANA_SAFE)
    return p
