// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {WalletGas} from "./WalletGas.sol";
import {CallbackWallet, DigestWallet} from "./Wallet.t.sol";

contract LargeReplyWallet {
    function isValidSignature(bytes32, bytes calldata proof) external pure returns (bytes4) {
        bool approved = proof.length == 1;
        // Both replies start with the correct ABI word. Only one call succeeds.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x1626ba7e))
            if iszero(approved) { revert(ptr, 0x100000) }
            return(ptr, 0x100000)
        }
    }
}

contract SidenotesGasTest is WalletGas {
    function testWalletGasDirectAtBothByteLimits() public {
        Post memory p = Post(alice, string(new bytes(4000)), string(new bytes(200)), 0, 0, 0, DEADLINE);
        bytes memory data = abi.encodeCall(Sidenotes.post, (p.text, p.topic, p.parent, p.kind));
        assertSameAtWalletGas(alice, address(notes), data);

        vm.recordLogs();
        _direct(p);
        _assertNote(p, 0, 0, 0);
        _assertTarget(p.topic, 100, 100, 1);
    }

    function testWalletGasEOAAtDeadline() public {
        Post memory p = _sample();
        vm.warp(p.deadline);
        _checkRelay(p, _sign(p), 0, 0, 0);
        _assertAuthor(alice, 1, 100);
    }

    function testWalletGasERC1271WithLargeProofAndDistinctPredecessors() public {
        DigestWallet wallet = new DigestWallet();
        Post memory p = _sample();
        _direct(p);
        vm.roll(110);
        p.writer = address(wallet);
        p.topic = "other";
        wallet.approveDigest(_digest(p), hex"01");
        _relay(p, hex"01");
        vm.roll(120);
        notes.post("", "third", 0, 1);

        vm.roll(130);
        p.topic = "imd:job:7";
        p.text = string(new bytes(4000));
        p.nonce = 1;
        bytes memory proof = new bytes(5000);
        wallet.approveDigest(_digest(p), proof);
        _checkRelay(p, proof, 100, 110, 120);
        _assertAuthor(address(wallet), 2, 130);
        _assertTarget(p.topic, 100, 130, 2);
    }

    function testWalletGasDelegatedKeyAndWalletFallback() public {
        Post memory p = _sample();
        vm.etch(alice, abi.encodePacked(hex"ef0100", address(new DigestWallet())));
        _checkRelay(p, _sign(p), 0, 0, 0);

        // A 65-byte proof that fails key recovery must still reach the delegate.
        p.nonce = 1;
        p.kind = 2;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(BOB_KEY, _digest(p));
        bytes memory proof = abi.encodePacked(r, s, v);
        DigestWallet(alice).approveDigest(_digest(p), proof);
        _checkRelay(p, proof, 100, 100, 100);
        _assertAuthor(alice, 2, 100);
        _assertTarget(p.topic, 100, 100, 1);
    }

    function testWalletGasWhenValidatorCatchesFailedNestedPost() public {
        Post memory p = _sample();
        p.writer = address(new CallbackWallet());
        _checkRelay(p, "", 0, 0, 0);
        _assertTarget("other", 0, 0, 0);
        _assertAuthor(p.writer, 1, 100);
    }

    function testWalletResponseCopyIsBoundedOnSuccessAndRevert() public {
        address writer = address(new LargeReplyWallet());
        // Expanding memory for 1 MiB costs about 2.2M gas. This pays for the
        // validator's expansion but cannot pay for a second copy in Sidenotes.
        vm.expectRevert(Sidenotes.InvalidSignature.selector);
        vm.prank(sponsor);
        notes.postWithSig{gas: 3_000_000}(writer, "", "t", 0, 0, DEADLINE, "");
        _assertAuthor(writer, 0, 0);
        _assertTarget("t", 0, 0, 0);
        require(notes.lastGlobal() == 0, "reverted proof moved global head");

        bytes memory data = abi.encodeCall(Sidenotes.postWithSig, (writer, "", "t", 0, 0, DEADLINE, hex"01"));
        assertSameAtWalletGas(sponsor, address(notes), data);
        vm.recordLogs();
        vm.prank(sponsor);
        notes.postWithSig{gas: 3_000_000}(writer, "", "t", 0, 0, DEADLINE, hex"01");
        _assertNote(Post(writer, "", "t", 0, 0, 0, DEADLINE), 0, 0, 0);
        _assertAuthor(writer, 1, 100);
        _assertTarget("t", 100, 100, 1);
    }

    function _checkRelay(Post memory p, bytes memory proof, uint64 prevTarget, uint64 prevAuthor, uint64 prevGlobal)
        private
    {
        bytes memory data =
            abi.encodeCall(Sidenotes.postWithSig, (p.writer, p.text, p.topic, p.parent, p.kind, p.deadline, proof));
        assertSameAtWalletGas(sponsor, address(notes), data);

        // After the helper restores state, require the exact expected event as well.
        vm.recordLogs();
        _relay(p, proof);
        _assertNote(p, prevTarget, prevAuthor, prevGlobal);
        _assertAuthor(sponsor, 0, 0);
    }
}
