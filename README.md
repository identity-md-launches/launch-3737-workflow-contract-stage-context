# Sidenotes

Sidenotes is a shared Ethereum index of public messages that apps can find by author, target or note ID.

[Solidity source](src/Sidenotes.sol) · [JSON ABI](docs/abi/Sidenotes.json)

**Status** — Contract and local tests only. Ethereum mainnet (chain ID 1) is the intended network. Independent review and resolution of every high and medium finding must precede deployment. There is no live address or Sourcify result yet. Deployment, orders, a manifest, the script and the site are outside this item.

## Posting

```solidity
function post(string text, string target, bytes32 parent, uint8 kind)
function postWithSig(address author, string text, string target, bytes32 parent,
                     uint8 kind, uint256 deadline, bytes signature)
```

`post` uses the caller as author. Anyone can send `postWithSig` and pay for gas on behalf of the signer. Each successful call consumes exactly one author nonce, starting at zero and shared across all targets, kinds and both methods. Neither method returns a value. Read the note ID from the receipt.

Text may contain 0–4,000 bytes and the target must contain 1–200 bytes. The contract preserves the supplied bytes, including case, and accepts any `bytes32` parent and any `uint8` kind. It rejects the zero author. Treat both strings as untrusted plain text. Never interpret them as HTML or turn links into clickable content.

Notes cost gas and are public forever. The immutable contract has no owner, proxy, pause, admin, token, fees, payouts or external service. All entry points reject ETH. There is no receive function or fallback.

## Logs and indexes

Every successful post emits one event. The text and target strings live in the log only.

```solidity
event Note(
    bytes32 indexed id, address indexed author, bytes32 indexed targetHash,
    bytes32 parent, uint8 kind, uint64 prevBlock, uint64 prevAuthorBlock,
    uint64 prevGlobalBlock, uint256 nonce, string target, string text
);
```

Use the **pre-increment** nonce. The ID uses standard ABI encoding with four 32-byte words.

```solidity
id = keccak256(abi.encode(block.chainid, address(this), author, uint256(nonce)))
targetHash = keccak256(bytes(target))
```

| View | Return values | Meaning |
| --- | --- | --- |
| `target(bytes32 targetHash)` | `uint64 first, uint64 last, uint128 count` | First and latest blocks of any kind, plus the number of kind 0 posts |
| `author(address account)` | `uint192 nonce, uint64 last` | Next nonce and latest block for this author |
| `lastGlobal()` | `uint64` | Latest block across all notes |

Each target and author occupies one storage slot. A third index uses one global slot. Missing entries read as zero. The contract checks the block number before narrowing and reverts on counter overflow. All kinds update all three last blocks. Likes and hides leave the kind 0 count unchanged.

To read backwards, start at the relevant last block. Fetch **all** matching `Note` logs of every kind from this contract in that block, filtering by indexed author or target hash as appropriate. Process them in descending log-index order. Follow the **earliest** matching log's `prevBlock`, `prevAuthorBlock` or `prevGlobalBlock` for the chosen index. Stop at zero. Each pointer holds the corresponding last block just before that post, so later logs in the same block can point to the current block.

**Genesis simulations.** Start posting at block 1 or later. Zero marks both an unseen target and the end of each history. If a simulation posts at block 0, the next post to that target at a positive height overwrites `first`. A backward walk also misses block 0 because all three pointers use zero for a missing predecessor. This contract can only receive mainnet posts at positive heights.

## Signing a sponsored post

Read `author(account).nonce` and choose a Unix timestamp in seconds for `deadline`. Sign [EIP-712 typed data](https://eips.ethereum.org/EIPS/eip-712) with primary type `Post`. Use the exact field order below. Set the domain name to `Sidenotes`, version to the string `1`, chain ID to the current chain ID and verifying contract to the deployed Sidenotes address.

```text
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
Post(address author,string text,string target,bytes32 parent,uint8 kind,uint256 nonce,uint256 deadline)
```

Pass the original strings to the wallet. For a manual digest, let `DOMAIN_TYPEHASH` and `POST_TYPEHASH` be the Keccak-256 hashes of the respective lines above, excluding newlines.

```solidity
domain = keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Sidenotes"),
                              keccak256("1"), block.chainid, address(this)))
message = keccak256(abi.encode(POST_TYPEHASH, author, keccak256(bytes(text)),
                               keccak256(bytes(target)), parent, kind, uint256(nonce), deadline))
digest = keccak256(abi.encodePacked(hex"1901", domain, message))
```

- Accounts without code sign the digest directly. Supply 65 bytes in `r || s || v` order, with low `s` and `v` equal to 27 or 28. Do not apply a personal-message prefix.
- An EIP-7702 delegated account (exactly 23 bytes of code, `0xef0100` followed by a 20-byte delegate address) can still sign with its own key using the same rules. Sidenotes accepts a valid key signature without consulting the delegate. Otherwise it tries ERC-1271 on the author account.
- All other accounts with code use [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) exclusively. Sidenotes passes the entire signature, of any length, to `isValidSignature(bytes32,bytes)` by `STATICCALL`. Success requires an ABI word containing `bytes4(0x1626ba7e)` padded on the right with zeros. Wallet denial is final on this path.
- Submit the signed fields and signature to `postWithSig`. The contract supplies the current nonce. The sponsor is unrestricted. A signature is timely through `block.timestamp == deadline`. Another post by that author changes the digest, so obtain a fresh signature if the nonce advances. A failed submission consumes no nonce.

## App conventions

These are unenforced. Kind **0** is a note, **1** a like and **2** a hide. Use a zero parent for a standalone note. Replies keep the parent's target and put its note ID in `parent`. Likes reference the liked note. A hide references the author's own post. Apps should check that the authors match and suppress that post from display. Its log remains public.

Use lowercase targets without a trailing slash. Personal posts target the author's own address.

| Subject | Target |
| --- | --- |
| Job | `imd:job:<id>` |
| Launch | `imd:launch:<number>` |
| Site | `https://name.imd.site` |
| Ethereum address | `eip155:1:0x…` |
| Transaction | `eip155:1:tx:0x…` |
| Token ID 7 | `eip155:1:0x…/7` |

## Build and test

Use Foundry with Solidity 0.8.26 installed locally. There are no package or library dependencies. The [build profile](foundry.toml) selects Cancun, via IR and 200 optimizer runs, disables the bytecode metadata hash and CBOR trailer, and grants no FFI or filesystem permissions.

```sh
forge build --offline --sizes
forge test --offline
forge fmt --check
forge inspect --offline src/Sidenotes.sol:Sidenotes abi --json > docs/abi/Sidenotes.json
sha256sum src/Sidenotes.sol
```

The [tests](test/) check byte limits, exact event bytes, same-block and cross-block histories, packed storage, overflow, the typed-data digest, shared nonces, tampering, expiry, replay, wallet validation and rollback. Randomized sequences reconstruct expected values from the entire history before each post.

## After deployment

Record the reviewed source revision, real mainnet address and creation transaction hash. Set `RPC_URL`, `ADDRESS` and `CREATION_TX` from the mainnet endpoint and deployment receipt. From the same revision, check the chain and compare the entire runtime before [submitting to Sourcify with Foundry](https://docs.sourcify.dev/docs/verify-via-foundry/). There are no constructor arguments.

```sh
test "$(cast chain-id --rpc-url "$RPC_URL")" = 1 &&
test "$(cast code --rpc-url "$RPC_URL" "$ADDRESS")" = "$(forge inspect --offline src/Sidenotes.sol:Sidenotes deployedBytecode)" &&
forge verify-contract --chain 1 --verifier sourcify --watch \
  --creation-transaction-hash "$CREATION_TX" "$ADDRESS" src/Sidenotes.sol:Sidenotes
```

Record the verification URL and the reported creation and runtime matches. The build intentionally omits the metadata fingerprint. Preserve the source SHA-256 separately and report the [match level Sourcify returns](https://docs.sourcify.dev/docs/exact-match-vs-match/). Only deployment can establish the actual address, on-chain bytecode and verification status.
