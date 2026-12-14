// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {SidenotesTest} from "./SidenotesTest.sol";

contract DigestWallet {
    bytes32 private approved;
    bytes32 private proof;

    function approveDigest(bytes32 digest, bytes calldata signature) external {
        approved = digest;
        proof = keccak256(signature);
    }

    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        if (digest == approved && keccak256(signature) == proof) return 0x1626ba7e;
        return 0xffffffff;
    }
}

contract AnswerWallet {
    bytes private answer;
    bool private shouldRevert;

    function setAnswer(bytes calldata data, bool fail) external {
        answer = data;
        shouldRevert = fail;
    }

    function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
        bytes memory data = answer;
        bool fail = shouldRevert;
        assembly ("memory-safe") {
            if fail { revert(add(data, 32), mload(data)) }
            return(add(data, 32), mload(data))
        }
    }
}

contract WritingWallet {
    uint256 public checks;

    function isValidSignature(bytes32, bytes calldata) external returns (bytes4) {
        ++checks;
        return 0x1626ba7e;
    }
}

contract CallbackWallet {
    function isValidSignature(bytes32, bytes calldata) external returns (bytes4) {
        // A static context must also prevent the nested call from writing a note.
        (bool success,) = msg.sender.call{gas: 150_000}(abi.encodeCall(Sidenotes.post, ("nested", "other", 0, 0)));
        require(!success);
        return 0x1626ba7e;
    }
}

contract SidenotesWalletTest is SidenotesTest {
    function testWalletArbitraryProofsAndSharedNonce() public {
        DigestWallet wallet = new DigestWallet();
        Post memory p = _sample();
        p.writer = address(wallet);
        _direct(p);
        p.nonce = 1;
        vm.roll(120);
        _walletPost(wallet, p, "", 100);
        p.nonce = 2;
        _walletPost(wallet, p, new bytes(65), 120);
        p.nonce = 3;
        _walletPost(wallet, p, new bytes(5000), 120);
        _assertAuthor(address(wallet), 4, 120);
        _assertAuthor(sponsor, 0, 0);
        _assertTarget(p.topic, 100, 120, 4);
    }

    function testFuzzWalletSignatures(bytes memory signature) public {
        DigestWallet wallet = new DigestWallet();
        Post memory p = _sample();
        p.writer = address(wallet);
        p.kind = 2;
        _walletPost(wallet, p, signature, 0);
        _assertAuthor(p.writer, 1, 100);
        _assertTarget(p.topic, 100, 100, 0);
    }

    function _walletPost(DigestWallet wallet, Post memory p, bytes memory signature, uint64 prev) private {
        wallet.approveDigest(_digest(p), signature);
        _reject(p, bytes.concat(signature, hex"ff"), Sidenotes.InvalidSignature.selector);
        vm.recordLogs();
        _relay(p, signature);
        _assertNote(p, prev, prev, prev);
        _reject(p, signature, Sidenotes.InvalidSignature.selector);
    }

    function testRejectTamperingAndExpiryEvenForApprovedWalletDigest() public {
        DigestWallet wallet = new DigestWallet();
        Post memory p = _sample();
        p.writer = address(wallet);
        wallet.approveDigest(_digest(p), hex"00ff");
        p.text = "two";
        _reject(p, hex"00ff", Sidenotes.InvalidSignature.selector);
        p.text = "one";
        vm.warp(DEADLINE + 1);
        _reject(p, hex"00ff", Sidenotes.Expired.selector);
    }

    function testRejectRevertedShortAndMalformedWalletResults() public {
        AnswerWallet wallet = new AnswerWallet();
        Post memory p = _sample();
        p.writer = address(wallet);
        bytes memory magic = abi.encode(bytes4(0x1626ba7e));
        wallet.setAnswer(magic, true);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer("", false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(hex"1626ba7e", false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(bytes.concat(hex"1626ba7e", new bytes(27)), false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(abi.encode(uint256(0x1626ba7e)), false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(abi.encode(bytes5(0x1626ba7e01)), false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(abi.encode(true), false);
        _reject(p, "", Sidenotes.InvalidSignature.selector);
        wallet.setAnswer(magic, false);
        _relay(p, "");
        _assertAuthor(p.writer, 1, 100);
    }

    function testCodeAccountCannotBypassWalletDenialWithECDSA() public {
        Post memory p = _sample();
        bytes memory sig = _sign(p);
        vm.etch(alice, address(new DigestWallet()).code);
        _reject(p, sig, Sidenotes.InvalidSignature.selector);
        // Matching the length of a delegation without its prefix is insufficient.
        vm.etch(alice, new bytes(23));
        _reject(p, sig, Sidenotes.InvalidSignature.selector);
    }

    function testDelegatedEOACanAlsoUseERC1271() public {
        Post memory p = _sample();
        bytes memory signedBeforeDelegation = _sign(p);
        vm.etch(alice, abi.encodePacked(hex"ef0100", address(new DigestWallet())));
        _relay(p, signedBeforeDelegation);

        p.nonce = 1;
        _walletPost(DigestWallet(alice), p, hex"1234", 100);

        // A 65-byte proof from a different key still goes to the wallet for approval.
        p.nonce = 2;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(BOB_KEY, _digest(p));
        _walletPost(DigestWallet(alice), p, abi.encodePacked(r, s, v), 100);
        _assertAuthor(alice, 3, 100);
    }

    function testWritingValidatorFailsInStaticContext() public {
        WritingWallet wallet = new WritingWallet();
        vm.expectRevert(Sidenotes.InvalidSignature.selector);
        notes.postWithSig{gas: 250_000}(address(wallet), "", "target", 0, 0, DEADLINE, hex"11");
        require(wallet.checks() == 0 && notes.lastGlobal() == 0);
        _assertAuthor(address(wallet), 0, 0);
        _assertTarget("target", 0, 0, 0);
    }

    function testNestedPostCannotChangePredecessors() public {
        Post memory p = _sample();
        _direct(p);
        vm.roll(150);
        p.writer = address(new CallbackWallet());
        vm.recordLogs();
        _relay(p, "");
        _assertNote(p, 100, 0, 100);
        _assertTarget("other", 0, 0, 0);
        _assertTarget(p.topic, 100, 150, 2);
        _assertAuthor(p.writer, 1, 150);
        require(notes.lastGlobal() == 150);
    }
}
