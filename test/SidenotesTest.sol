// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 key) external pure returns (address);
    function sign(uint256 key, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function chainId(uint256 id) external;
    function getChainId() external view returns (uint256);
    function roll(uint256 height) external;
    function warp(uint256 time) external;
    function prank(address sender) external;
    function deal(address account, uint256 balance) external;
    function etch(address account, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata data) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function snapshotState() external returns (uint256);
    function revertToState(uint256 snapshotId) external returns (bool);
    function revertToStateAndDelete(uint256 snapshotId) external returns (bool);
    function record() external;
    function accesses(address account) external returns (bytes32[] memory reads, bytes32[] memory writes);
    function load(address account, bytes32 slot) external view returns (bytes32);
    function store(address account, bytes32 slot, bytes32 value) external;
    function toString(address account) external pure returns (string memory);
    function eip712HashTypedData(string calldata json) external pure returns (bytes32);
}

abstract contract SidenotesTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant ALICE_KEY = uint256(keccak256("Sidenotes test Alice"));
    uint256 internal constant BOB_KEY = uint256(keccak256("Sidenotes test Bob"));
    uint256 internal constant DEADLINE = 2000;

    Sidenotes internal notes;
    address internal alice;
    address internal bob;
    address internal sponsor;

    struct Post {
        address writer;
        string text;
        string topic;
        bytes32 parent;
        uint8 kind;
        uint256 nonce;
        uint256 deadline;
    }

    // The supplied WalletGas helper uses these three forge-std assertions.
    function assertTrue(bool condition, string memory reason) internal pure {
        require(condition, reason);
    }

    function assertEq(bytes32 left, bytes32 right, string memory reason) internal pure {
        require(left == right, reason);
    }

    function assertEq(bytes memory left, bytes memory right, string memory reason) internal pure {
        require(keccak256(left) == keccak256(right), reason);
    }

    function setUp() public {
        vm.chainId(1);
        vm.roll(100);
        vm.warp(1000);
        notes = new Sidenotes();
        alice = vm.addr(ALICE_KEY);
        bob = vm.addr(BOB_KEY);
        sponsor = vm.addr(uint256(keccak256("Sidenotes test sponsor")));
    }

    function _sample() internal view returns (Post memory) {
        return Post(alice, "one", "imd:job:7", keccak256("parent"), 0, 0, DEADLINE);
    }

    function _direct(Post memory p) internal {
        vm.prank(p.writer);
        notes.post(p.text, p.topic, p.parent, p.kind);
    }

    function _relay(Post memory p, bytes memory signature) internal {
        vm.prank(sponsor);
        notes.postWithSig(p.writer, p.text, p.topic, p.parent, p.kind, p.deadline, signature);
    }

    function _digest(Post memory p) internal view returns (bytes32) {
        // Type hashes independently computed with cast keccak. The test supplies the expected nonce.
        bytes32 domain = keccak256(
            abi.encode(
                bytes32(0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f),
                keccak256("Sidenotes"),
                keccak256("1"),
                vm.getChainId(),
                address(notes)
            )
        );
        bytes32 message = keccak256(
            abi.encode(
                bytes32(0xcb6ca463b51487254280b35eda7dabe8e8dd327b9d452e1ff776ac9783d77e83),
                p.writer,
                keccak256(bytes(p.text)),
                keccak256(bytes(p.topic)),
                p.parent,
                p.kind,
                p.nonce,
                p.deadline
            )
        );
        return keccak256(bytes.concat(hex"1901", domain, message));
    }

    function _sign(Post memory p) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_KEY, _digest(p));
        return abi.encodePacked(r, s, v);
    }

    function _assertNote(Post memory p, uint64 prevTarget, uint64 prevAuthor, uint64 prevGlobal) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1, "log count");
        Vm.Log memory entry = logs[0];
        require(entry.emitter == address(notes), "emitter");
        require(entry.topics.length == 4, "topic count");
        // cast sig-event 'Note(bytes32,address,bytes32,bytes32,uint8,uint64,uint64,uint64,uint256,string,string)'
        require(entry.topics[0] == 0x94d608d7839641065dab138f6f1de153b120f8e2ab086f1b58f7a91c50e0197c, "event");
        bytes32 id = keccak256(abi.encode(vm.getChainId(), address(notes), p.writer, p.nonce));
        require(entry.topics[1] == id, "id");
        require(entry.topics[2] == bytes32(uint256(uint160(p.writer))), "author");
        require(entry.topics[3] == keccak256(bytes(p.topic)), "target hash");
        bytes memory data = abi.encode(p.parent, p.kind, prevTarget, prevAuthor, prevGlobal, p.nonce, p.topic, p.text);
        require(keccak256(entry.data) == keccak256(data), "Note data");
    }

    function _assertAuthor(address writer, uint192 nonce, uint64 last) internal view {
        (uint192 actualNonce, uint64 actualLast) = notes.author(writer);
        require(actualNonce == nonce && actualLast == last, "author state");
    }

    function _assertTarget(string memory topic, uint64 first, uint64 last, uint128 count) internal view {
        (uint64 a, uint64 b, uint128 c) = notes.target(keccak256(bytes(topic)));
        require(a == first && b == last && c == count, "target state");
    }

    function _state(Post memory p) private view returns (bytes32) {
        (uint64 first, uint64 last, uint128 count) = notes.target(keccak256(bytes(p.topic)));
        (uint192 nonce, uint64 authorLast) = notes.author(p.writer);
        return keccak256(abi.encode(first, last, count, nonce, authorLast, notes.lastGlobal()));
    }

    function _reject(Post memory p, bytes memory signature, bytes4 errorSelector) internal {
        bytes32 beforePost = _state(p);
        vm.recordLogs();
        vm.expectRevert(errorSelector);
        _relay(p, signature);
        require(vm.getRecordedLogs().length == 0, "log on rejection");
        require(_state(p) == beforePost, "changed state on rejection");
    }
}
