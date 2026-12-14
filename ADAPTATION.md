# Sidenotes launch adaptation

The Ethereum launch needs one contract, `Sidenotes`, with no constructor arguments and zero ETH. Its implicit nonpayable constructor already works on an empty chain. There is no owner, initializer or external deployment dependency. The ABI, storage layout, event format, ID and EIP-712 digest are unchanged.

Both imported low-severity findings reproduced locally on the original source.

## Sponsored posts from delegated accounts

Finding `8870657ce795384c560ca405737bfdfa65ce9e598052025c1740ffa79d6dadeb`

At block 100 on simulated chain 1, a valid nonce-zero signature for “one” on `imd:job:7` should have published the note. With an EIP-7702 delegation to code without ERC-1271, the original contract reverted with `InvalidSignature` and left the nonce at zero. Clearing the delegation let the same signature succeed.

- `src/Sidenotes.sol` shares the existing 65-byte, low-`s` ECDSA check between accounts without code and accounts with an exact 23-byte `0xef0100 || delegate` designator. A delegated author's own signature suffices. Other proofs still go to ERC-1271. Ordinary contract wallets retain exclusive control over validation.
- `test/Signatures.t.sol` exercises valid, malformed, malleable, wrong-key and replayed signatures with and without delegation. It checks the event and nonce on success.
- `test/Wallet.t.sol` covers a signature made before delegation, delegated ERC-1271 proofs of different lengths and denial by ordinary wallets, including 23-byte code without the prefix.
- `README.md` explains which signature paths each account can use.

## Genesis-only history limitation

Finding `ce68cc883024101305c10b187e69f9ff5dc8f42f412e2eb5eb03706a09f377fa`

Two simulated notes by the same author on target `t` at heights 0 and 5 produced `(first, last, count) = (5, 5, 2)`. The first post was at height 0, but zero also marks an unseen target. The second event's three zero pointers cannot distinguish the genesis post from an empty history.

- `test/History.t.sol` captures both index snapshots and the second event. The approved workflow calls for documenting this simulation limit. Mainnet posts occur at positive heights, so the index logic stays unchanged.
- `README.md` advises starting simulations at height 1 or later and clarifies traversal across all kinds in log-index order.

## Local verification

- Offline `forge build`, `forge build --sizes`, `forge fmt --check` and `forge test` passed with Solidity 0.8.26 and the original Cancun profile. All 30 tests also passed with 10,000 runs per fuzz test using the supplied seed. The focused delegation, wallet denial and genesis tests passed under Prague too.
- The exported ABI matches `docs/abi/Sidenotes.json` byte for byte. The compiler warns about parameters sharing names with the public getters. These names preserve the reviewed ABI.
- A local zero-value CREATE2 rehearsal checked the predicted address, runtime bytes and a sponsored post after deployment. The init code is 2,641 bytes and the runtime is 2,615 bytes. A local scan using the supplied reachability rules found no forbidden runtime opcodes.
- Forge flags the deadline comparison, casts and event after validation. The deadline is inclusive, the block height is bounds-checked and the three-byte cast deliberately reads only the prefix after checking code length. Wallet validation uses `STATICCALL`, and the callback test confirms a nested post cannot write.

The protected suites require `forge-std/Test.sol` and `floor/OwnerChecks.sol`, which are absent here. Slither and Mythril were also unavailable. Independent review, the manifest, deployment and Sourcify verification remain later stages.
