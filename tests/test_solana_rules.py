"""Tests for Solana rule detection."""

from chainaudit import solana_rules


def test_safe_anchor_code_no_findings():
    src = """
    use anchor_lang::prelude::*;
    declare_id!("11111111111111111111111111111111");
    #[program]
    pub mod m {
        use super::*;
        pub fn x(ctx: Context<X>, a: u64) -> Result<()> {
            ctx.accounts.v.balance = ctx.accounts.v.balance.checked_add(a).unwrap();
            Ok(())
        }
    }
    #[derive(Accounts)]
    pub struct X<'info> {
        pub authority: Signer<'info>,
        #[account(init, payer = authority, space = 8 + 32)]
        pub v: Account<'info, V>,
        pub system_program: Program<'info, System>,
    }
    #[account] pub struct V { pub balance: u64 }
    """
    assert solana_rules.scan_source(src) == []


def test_unsafe_anchor_code_flags():
    src = """
    use anchor_lang::prelude::*;
    use solana_program::program::invoke;
    declare_id!("11111111111111111111111111111111");
    #[program]
    pub mod m {
        use super::*;
        pub fn x(ctx: Context<X>, a: u64) -> Result<()> {
            ctx.accounts.v.balance = ctx.accounts.v.balance + a;
            invoke(&ix, &[])?;
            Ok(())
        }
    }
    #[derive(Accounts)]
    pub struct X<'info> {
        pub authority: AccountInfo<'info>,
        #[account(mut)]
        pub v: Account<'info, V>,
    }
    #[account] pub struct V { pub balance: u64 }
    """
    findings = solana_rules.scan_source(src)
    ids = {f["rule_id"] for f in findings}
    # missing-signer-check, integer-overflow, reentrancy-cpi should all fire.
    assert "missing-signer-check" in ids
    assert "integer-overflow" in ids
    assert "reentrancy-cpi" in ids


def test_count_vs_count_partial_mitigation():
    # Two triggers, one safe usage → still vulnerable.
    src = """
    use anchor_lang::prelude::*;
    use solana_program::program::invoke;
    declare_id!("11111111111111111111111111111111");
    #[program]
    pub mod m {
        use super::*;
        pub fn x(ctx: Context<X>) -> Result<()> {
            invoke(&ix1, &[])?;
            invoke(&ix2, &[])?;
            Ok(())
        }
    }
    #[derive(Accounts)]
    pub struct X<'info> {
        pub authority: Signer<'info>,
    }
    """
    findings = solana_rules.scan_source(src)
    rcpi = [f for f in findings if f["rule_id"] == "reentrancy-cpi"]
    assert rcpi, "expected reentrancy-cpi to fire when triggers > safe usage"
