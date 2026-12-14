// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {SidenotesTest, Vm} from "./SidenotesTest.sol";
import {DigestWallet} from "./Wallet.t.sol";

contract SidenotesRelayTest is SidenotesTest {
    function testCompetingSponsorsAndOutOfOrderSignatures() public {
        Post memory first = _sample();
        Post memory rival = Post(alice, "alternative", "other", 0, 0, 0, DEADLINE);
        Post memory next = Post(alice, "", "other", keccak256("reply"), 1, 1, DEADLINE);
        bytes memory firstSig = _sign(first);
        bytes memory rivalSig = _sign(rival);
        bytes memory nextSig = _sign(next);

        _reject(next, nextSig, Sidenotes.InvalidSignature.selector);
        vm.recordLogs();
        _relay(first, firstSig);
        _assertNote(first, 0, 0, 0);

        sponsor = bob;
        _reject(rival, rivalSig, Sidenotes.InvalidSignature.selector);
        _reject(first, firstSig, Sidenotes.InvalidSignature.selector);
        // The exact proof that arrived too early is now usable by a different sponsor.
        vm.recordLogs();
        _relay(next, nextSig);
        _assertNote(next, 0, 100, 100);
        _assertTarget(next.topic, 100, 100, 0);
        _assertAuthor(alice, 2, 100);
        _assertAuthor(bob, 0, 0);
    }

    function testWalletApprovalIsCheckedAgainAtSubmission() public {
        DigestWallet wallet = new DigestWallet();
        Post memory p = _sample();
        p.writer = address(wallet);
        bytes memory proof = hex"0102ff";
        bytes32 digest = _digest(p);
        wallet.approveDigest(digest, proof);

        // Simulate a sponsor's successful preflight before the wallet revokes approval.
        uint256 beforeSimulation = vm.snapshotState();
        _relay(p, proof);
        _assertAuthor(p.writer, 1, 100);
        require(vm.revertToStateAndDelete(beforeSimulation), "undo preflight");
        wallet.approveDigest(digest, hex"03");
        _reject(p, proof, Sidenotes.InvalidSignature.selector);

        vm.roll(101);
        vm.warp(p.deadline);
        wallet.approveDigest(digest, proof);
        vm.recordLogs();
        _relay(p, proof);
        _assertNote(p, 0, 0, 0);
        _reject(p, proof, Sidenotes.InvalidSignature.selector);
        _assertAuthor(p.writer, 1, 101);
        _assertTarget(p.topic, 101, 101, 1);
    }

    /// forge-config: default.fuzz.runs = 512
    function testFuzzDirectAndSponsoredReceiptsMatch(bytes32 body, bytes32 topic, bytes32 parent, uint8 kind) public {
        Post memory p = Post(
            alice,
            string(abi.encodePacked(body, hex"00ff")),
            string(abi.encodePacked(topic, hex"00")),
            parent,
            kind,
            1,
            type(uint256).max
        );
        _direct(_sample());
        vm.roll(110);
        _direct(Post(bob, "", p.topic, 0, 2, 0, DEADLINE));
        vm.roll(120);
        _direct(Post(sponsor, "", "different", 0, 1, 0, DEADLINE));
        vm.roll(130);

        uint256 beforePost = vm.snapshotState();
        vm.recordLogs();
        _direct(p);
        Vm.Log[] memory direct = vm.getRecordedLogs();
        require(direct.length == 1 && direct[0].emitter == address(notes), "expected direct Note");
        _assertIndexes(p);

        require(vm.revertToStateAndDelete(beforePost), "restore pre-post state");
        bytes memory signature = _sign(p);
        vm.recordLogs();
        _relay(p, signature);
        assertEq(abi.encode(vm.getRecordedLogs()), abi.encode(direct), "sponsor changed receipt");
        _assertIndexes(p);
    }

    function _assertIndexes(Post memory p) private view {
        _assertAuthor(alice, 2, 130);
        _assertAuthor(bob, 1, 110);
        _assertAuthor(sponsor, 1, 120);
        _assertTarget(p.topic, 110, 130, p.kind == 0 ? 1 : 0);
        require(notes.lastGlobal() == 130, "wrong global head");
    }
}
