// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {SidenotesTest, Vm} from "./SidenotesTest.sol";

contract SidenotesTraversalTest is SidenotesTest {
    enum Index {
        Global,
        Author,
        Target
    }

    mapping(uint64 => Vm.Log[]) private pages;

    function testReadAllNotesInOneBlock() public {
        _roundTrip(0);
    }

    function testReadSeparateBlocksUpToMaxHeight() public {
        _roundTrip(type(uint8).max);
    }

    function testReadAcrossBlocksContainingOnlyLikesAndHides() public {
        // Groups of 3, 1, 3, 1, 1 logs. The three feeds have different heads.
        _roundTrip(0xcc);
    }

    function testFuzzReadWithDifferentBlockBoundaries(uint8 boundaries) public {
        _roundTrip(boundaries);
    }

    function _id(address writer, uint256 nonce) private view returns (bytes32) {
        return keccak256(abi.encode(uint256(1), address(notes), writer, nonce));
    }

    function _roundTrip(uint8 boundaries) private {
        bytes32 root = _id(alice, 0);
        bytes32 reply = _id(bob, 0);
        bytes32 other = _id(alice, 1);
        Post[9] memory posts = [
            Post(alice, "root", "t", 0, 0, 0, DEADLINE),
            Post(bob, "reply", "t", root, 0, 0, DEADLINE),
            Post(alice, "elsewhere", "u", 0, 0, 1, DEADLINE),
            Post(bob, "", "u", other, 1, 1, DEADLINE),
            Post(bob, "", "t", reply, 2, 2, DEADLINE),
            Post(alice, "", "u", other, 2, 2, DEADLINE),
            Post(alice, "", "t", reply, 1, 3, DEADLINE),
            Post(alice, "again", "u", 0, 0, 4, DEADLINE),
            Post(bob, "", "v", 0, 255, 3, DEADLINE)
        ];
        uint64 height = type(uint64).max - 8;
        for (uint256 i; i < posts.length; ++i) {
            if (i != 0 && (boundaries >> (i - 1)) & 1 != 0) ++height;
            vm.roll(height);
            vm.recordLogs();
            Post memory p = posts[i];
            if (p.writer == alice && p.nonce % 2 == 1) _relay(p, _sign(p));
            else _direct(p);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            require(logs.length == 1 && logs[0].emitter == address(notes), "expected one receipt");
            pages[height].push(logs[0]);
        }

        bytes32 topic = keccak256("t");
        (, uint64 topicHead, uint128 count) = notes.target(topic);
        (uint192 nonce, uint64 authorHead) = notes.author(alice);
        require(count == 2 && nonce == 5, "unexpected feed counts");
        assertEq(
            _walk(Index.Target, topicHead, topic),
            abi.encode(_id(alice, 3), _id(bob, 2), reply, root),
            "target traversal"
        );
        assertEq(
            _walk(Index.Author, authorHead, bytes32(uint256(uint160(alice)))),
            abi.encode(_id(alice, 4), _id(alice, 3), _id(alice, 2), other, root),
            "author traversal"
        );
        assertEq(
            _walk(Index.Global, notes.lastGlobal(), 0),
            abi.encode(
                _id(bob, 3), _id(alice, 4), _id(alice, 3), _id(alice, 2), _id(bob, 2), _id(bob, 1), other, reply, root
            ),
            "global traversal"
        );
    }

    // Visit only blocks reachable from the view. Reading newest first leaves the
    // earliest matching log's pointer as the next cursor, even for a sparse filter.
    function _walk(Index index, uint64 cursor, bytes32 filter) private view returns (bytes memory ids) {
        while (cursor != 0) {
            Vm.Log[] storage page = pages[cursor];
            uint64 next = cursor;
            for (uint256 i = page.length; i > 0; --i) {
                Vm.Log storage entry = page[i - 1];
                if (index == Index.Author && entry.topics[2] != filter) continue;
                if (index == Index.Target && entry.topics[3] != filter) continue;
                ids = bytes.concat(ids, entry.topics[1]);
                (,, uint64 prevTarget, uint64 prevAuthor, uint64 prevGlobal,,,) =
                    abi.decode(entry.data, (bytes32, uint8, uint64, uint64, uint64, uint256, string, string));
                next = index == Index.Target ? prevTarget : index == Index.Author ? prevAuthor : prevGlobal;
            }
            require(next < cursor, "empty page or cyclic history");
            cursor = next;
        }
    }
}
