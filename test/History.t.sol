// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {SidenotesTest} from "./SidenotesTest.sol";

contract SidenotesHistoryTest is SidenotesTest {
    function testBlockZeroSimulationSharesTheEmptyIndexSentinel() public {
        Post memory p = Post(alice, "a", "t", 0, 0, 0, DEADLINE);
        vm.roll(0);
        _direct(p);
        _assertTarget(p.topic, 0, 0, 1);
        _assertAuthor(alice, 1, 0);
        require(notes.lastGlobal() == 0);

        // Block zero is indistinguishable from no predecessor in all three indexes.
        vm.roll(5);
        p.text = "b";
        p.nonce = 1;
        vm.recordLogs();
        _direct(p);
        _assertNote(p, 0, 0, 0);
        _assertTarget(p.topic, 5, 5, 2);
        _assertAuthor(alice, 2, 5);
        require(notes.lastGlobal() == 5);
    }

    function testSameBlockAndDistinctPredecessors() public {
        Post memory a = _sample();
        a.kind = 1;
        vm.recordLogs();
        _direct(a);
        _assertNote(a, 0, 0, 0);
        _assertTarget(a.topic, 100, 100, 0);

        a.nonce = 1;
        a.kind = 0;
        vm.recordLogs();
        _relay(a, _sign(a));
        _assertNote(a, 100, 100, 100);
        _assertTarget(a.topic, 100, 100, 1);

        vm.roll(101);
        Post memory b = Post(bob, "B", "imd:launch:4", 0, 0, 0, DEADLINE);
        vm.recordLogs();
        _direct(b);
        _assertNote(b, 0, 0, 100);

        vm.roll(102);
        a.nonce = 2;
        a.topic = b.topic;
        a.kind = 2;
        vm.recordLogs();
        _direct(a);
        _assertNote(a, 101, 100, 101);
        _assertTarget(a.topic, 101, 102, 1);

        vm.roll(103);
        b.nonce = 1;
        b.topic = "https://name.imd.site";
        b.kind = 255;
        vm.recordLogs();
        _direct(b);
        _assertNote(b, 0, 101, 102);
        _assertTarget(b.topic, 103, 103, 0);

        vm.roll(104);
        a.nonce = 3;
        a.topic = "imd:job:7";
        a.kind = 0;
        vm.recordLogs();
        _relay(a, _sign(a));
        _assertNote(a, 100, 102, 103);
        _assertTarget(a.topic, 100, 104, 2);

        b.nonce = 2;
        b.topic = a.topic;
        b.kind = 1;
        vm.recordLogs();
        _direct(b);
        _assertNote(b, 104, 103, 104);
        _assertTarget(a.topic, 100, 104, 2);
        _assertAuthor(alice, 4, 104);
        _assertAuthor(bob, 3, 104);
        _assertAuthor(sponsor, 0, 0);
        require(notes.lastGlobal() == 104);
    }

    struct Entry {
        address writer;
        bytes32 targetHash;
        uint8 kind;
        uint64 height;
    }

    function testFuzzMixedHistory(bytes32 seed) public {
        string[3] memory topics = ["X", "x", "imd:job:5"];
        Entry[] memory entries = new Entry[](16);
        uint64 height = 100;
        for (uint256 i; i < entries.length; ++i) {
            uint256 choice = uint256(keccak256(abi.encode(seed, i)));
            if (choice & 1 == 1) height += 1 + uint64((choice >> 1) % 4);
            vm.roll(height);
            Post memory p = _sample();
            p.writer = choice & 8 == 0 ? alice : bob;
            p.topic = topics[(choice >> 4) % topics.length];
            p.kind = choice & 64 == 0 ? 0 : uint8(choice >> 8);
            p.parent = bytes32(choice);
            p.text = string(abi.encodePacked(seed, i));
            _checkStep(entries, i, p, height, p.writer == alice && choice & 128 != 0);
        }
        _assertAuthor(sponsor, 0, 0);
    }

    function _checkStep(Entry[] memory entries, uint256 i, Post memory p, uint64 height, bool relay) private {
        // Reconstruct from the entire prefix, independently of the contract's rolling indexes.
        bytes32 targetHash = keccak256(bytes(p.topic));
        uint64 first = height;
        uint64 prevTarget;
        uint64 prevAuthor;
        uint128 count;
        uint192 nonce;
        for (uint256 j; j < i; ++j) {
            Entry memory past = entries[j];
            if (past.writer == p.writer) {
                ++nonce;
                prevAuthor = past.height;
            }
            if (past.targetHash == targetHash) {
                if (past.height < first) first = past.height;
                if (past.kind == 0) ++count;
                prevTarget = past.height;
            }
        }
        p.nonce = nonce;
        vm.recordLogs();
        if (relay) _relay(p, _sign(p));
        else _direct(p);
        _assertNote(p, prevTarget, prevAuthor, i == 0 ? 0 : entries[i - 1].height);
        _assertAuthor(p.writer, nonce + 1, height);
        _assertTarget(p.topic, first, height, count + (p.kind == 0 ? 1 : 0));
        require(notes.lastGlobal() == height);
        entries[i] = Entry(p.writer, targetHash, p.kind, height);
    }
}
