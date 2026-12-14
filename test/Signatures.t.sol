// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {SidenotesTest} from "./SidenotesTest.sol";

contract SidenotesSignatureTest is SidenotesTest {
    uint256 private constant CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    function testWalletTypedDataEncodingAndInclusiveDeadline() public {
        Post memory p = _sample();
        p.parent = bytes32(0);
        p.kind = 42;
        // Check the contract and the test helper against Foundry's EIP-712 JSON encoder.
        string memory json = string.concat(
            '{"types":{"EIP712Domain":[' '{"name":"name","type":"string"},{"name":"version","type":"string"},'
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],'
            '"Post":[{"name":"author","type":"address"},{"name":"text","type":"string"},'
            '{"name":"target","type":"string"},{"name":"parent","type":"bytes32"},'
            '{"name":"kind","type":"uint8"},{"name":"nonce","type":"uint256"},'
            '{"name":"deadline","type":"uint256"}]},'
            '"primaryType":"Post","domain":{"name":"Sidenotes","version":"1","chainId":1,"verifyingContract":"',
            vm.toString(address(notes)),
            '"},"message":{"author":"',
            vm.toString(alice),
            '","text":"one","target":"imd:job:7",'
            '"parent":"0x0000000000000000000000000000000000000000000000000000000000000000",'
            '"kind":42,"nonce":0,"deadline":2000}}'
        );
        bytes32 digest = vm.eip712HashTypedData(json);
        require(digest == _digest(p), "typed data mismatch");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_KEY, digest);
        vm.warp(DEADLINE);
        vm.recordLogs();
        _relay(p, abi.encodePacked(r, s, v));
        _assertNote(p, 0, 0, 0);
        _assertTarget(p.topic, 100, 100, 0);
        _assertAuthor(alice, 1, 100);
        _assertAuthor(sponsor, 0, 0);
        require(notes.lastGlobal() == 100);
    }

    function testRejectExpiredEvenOneSecondLate() public {
        Post memory p = _sample();
        bytes memory sig = _sign(p);
        vm.warp(DEADLINE + 1);
        _reject(p, sig, Sidenotes.Expired.selector);
    }

    function testEverySignedFieldBound() public {
        Post memory p = _sample();
        bytes memory sig = _sign(p);
        p.writer = bob;
        _invalid(p, sig);
        p.writer = alice;
        p.text = "One";
        _invalid(p, sig);
        p.text = "one";
        p.topic = "imd:job:8";
        _invalid(p, sig);
        // Same concatenated string bytes with a different split.
        p.text = "onei";
        p.topic = "md:job:7";
        _invalid(p, sig);
        p = _sample();
        p.parent = bytes32(0);
        _invalid(p, sig);
        p = _sample();
        p.kind = 1;
        _invalid(p, sig);
        p.kind = 0;
        ++p.deadline;
        _invalid(p, sig);
        --p.deadline;
        p.nonce = 1;
        _invalid(p, _sign(p));
        p.nonce = 0;
        _relay(p, sig);
        _assertAuthor(alice, 1, 100);
    }

    function testChainAndVerifyingContractBound() public {
        Post memory p = _sample();
        bytes memory sig = _sign(p);
        Sidenotes original = notes;
        notes = new Sidenotes();
        _invalid(p, sig);
        notes = original;
        vm.chainId(2);
        _invalid(p, sig);
        // A newly signed post and its id must use the live chain id.
        vm.recordLogs();
        _relay(p, _sign(p));
        _assertNote(p, 0, 0, 0);
    }

    function testOneNonceAcrossSponsorsKindsAndTargets() public {
        Post memory p = _sample();
        bytes memory stale = _sign(p);
        Post memory other = _sample();
        other.topic = "imd:launch:3";
        other.kind = 255;
        _direct(other);
        _invalid(p, stale);
        p.nonce = 1;
        bytes memory fresh = _sign(p);
        vm.roll(101);
        vm.recordLogs();
        _relay(p, fresh);
        _assertNote(p, 0, 100, 100);
        vm.roll(102);
        _invalid(p, fresh);
        sponsor = bob;
        _invalid(p, fresh);
        p.nonce = 2;
        vm.recordLogs();
        _direct(p);
        _assertNote(p, 101, 101, 101);
        _assertAuthor(alice, 3, 102);
        _assertAuthor(bob, 0, 0);
        _assertTarget(p.topic, 101, 102, 2);
    }

    function testRejectMalleableAndInvalidEOASignatures() public {
        _checkEOASignatures();
    }

    function testDelegatedEOAWithoutERC1271() public {
        // Use Sidenotes itself as a delegate with no isValidSignature function.
        vm.etch(alice, abi.encodePacked(hex"ef0100", address(notes)));
        _checkEOASignatures();
    }

    function _checkEOASignatures() private {
        Post memory p = _sample();
        bytes32 digest = _digest(p);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_KEY, digest);
        bytes32 highS = bytes32(CURVE_ORDER - uint256(s));
        uint8 flippedV = 55 - v;
        require(ecrecover(digest, flippedV, r, highS) == alice, "malleable twin");
        _invalid(p, abi.encodePacked(r, highS, flippedV));
        _invalid(p, abi.encodePacked(r, s, v - 27));
        _invalid(p, abi.encodePacked(r, s, uint8(29)));
        _invalid(p, abi.encodePacked(bytes32(0), s, v));
        _invalid(p, abi.encodePacked(r, bytes32(0), v));
        _invalid(p, abi.encodePacked(bytes32(CURVE_ORDER), s, v));
        _invalid(p, "");
        _invalid(p, abi.encodePacked(r, s));
        _invalid(p, abi.encodePacked(r, s, v, hex"00"));
        (uint8 otherV, bytes32 otherR, bytes32 otherS) = vm.sign(BOB_KEY, digest);
        _invalid(p, abi.encodePacked(otherR, otherS, otherV));
        bytes memory valid = abi.encodePacked(r, s, v);
        vm.recordLogs();
        _relay(p, valid);
        _assertNote(p, 0, 0, 0);
        _assertAuthor(alice, 1, 100);
        _invalid(p, valid);
    }

    function testFuzzRelayedPostAndReplay(
        uint16 textLength,
        uint8 topicLength,
        bytes32 parent,
        uint8 kind,
        uint256 deadline
    ) public {
        Post memory p = Post(
            alice,
            string(new bytes(textLength % 4001)),
            string(new bytes(1 + topicLength % 200)),
            parent,
            kind,
            0,
            deadline < 1000 ? 1000 : deadline
        );
        bytes memory sig = _sign(p);
        vm.recordLogs();
        _relay(p, sig);
        _assertNote(p, 0, 0, 0);
        _assertAuthor(alice, 1, 100);
        _assertTarget(p.topic, 100, 100, kind == 0 ? 1 : 0);
        _invalid(p, sig);
    }

    function _invalid(Post memory p, bytes memory sig) private {
        _reject(p, sig, Sidenotes.InvalidSignature.selector);
    }
}
