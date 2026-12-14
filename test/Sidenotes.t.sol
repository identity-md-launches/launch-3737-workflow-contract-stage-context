// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {SidenotesTest} from "./SidenotesTest.sol";

contract SidenotesCoreTest is SidenotesTest {
    function testEmptyIndex() public view {
        _assertAuthor(alice, 0, 0);
        _assertTarget("imd:job:7", 0, 0, 0);
        require(notes.lastGlobal() == 0);
    }

    function testZeroAuthorRejectedOnBothPaths() public {
        Post memory p = _sample();
        p.writer = address(0);
        vm.expectRevert(Sidenotes.ZeroAuthor.selector);
        _direct(p);
        _reject(p, new bytes(65), Sidenotes.ZeroAuthor.selector);
        _assertAuthor(address(0), 0, 0);
        require(notes.lastGlobal() == 0);
    }

    function testByteLimitsBothPaths() public {
        Post memory p = _sample();
        p.text = "";
        p.topic = "\x00";
        p.parent = bytes32(0);
        p.kind = 255;
        _bothPaths(p);

        p.nonce = 2;
        p.text = string(bytes.concat(new bytes(3996), hex"f09f8c8d"));
        p.topic = string(bytes.concat(new bytes(197), hex"e282ac"));
        p.kind = 0;
        _bothPaths(p);
        _assertTarget(p.topic, 100, 100, 2);
        _assertAuthor(alice, 4, 100);
    }

    function _bothPaths(Post memory p) private {
        vm.recordLogs();
        _direct(p);
        _assertNote(p, 0, p.nonce == 0 ? 0 : 100, p.nonce == 0 ? 0 : 100);
        ++p.nonce;
        vm.recordLogs();
        _relay(p, _sign(p));
        _assertNote(p, 100, 100, 100);
    }

    function testRejectOutOfRangeByteLengthsBothPaths() public {
        Post memory p = _sample();
        p.text = string(bytes.concat(new bytes(3997), hex"f09f8c8d"));
        _badLength(p, Sidenotes.TextTooLong.selector);
        p.text = "";
        p.topic = "";
        _badLength(p, Sidenotes.InvalidTargetLength.selector);
        p.topic = string(bytes.concat(new bytes(198), hex"e282ac"));
        _badLength(p, Sidenotes.InvalidTargetLength.selector);
    }

    function _badLength(Post memory p, bytes4 errorSelector) private {
        vm.expectRevert(errorSelector);
        _direct(p);
        _reject(p, _sign(p), errorSelector);
        _assertTarget(p.topic, 0, 0, 0);
        _assertAuthor(alice, 0, 0);
        require(notes.lastGlobal() == 0);
    }

    function testStringsAndParentAreOpaque() public {
        Post memory p = _sample();
        p.text = string(bytes.concat(hex"ff00", bytes("<b>plain text</b>")));
        p.topic = "Https://Name.IMD.site/";
        p.kind = 2;
        p.parent = bytes32(type(uint256).max);
        vm.recordLogs();
        _direct(p);
        _assertNote(p, 0, 0, 0);
        _assertTarget(p.topic, 100, 100, 0);
        _assertTarget("https://name.imd.site", 0, 0, 0);
    }

    function testFuzzDirectBytesAndFields(bytes memory text, bytes memory topic, bytes32 parent, uint8 kind) public {
        Post memory p = Post(bob, string(text), string(topic), parent, kind, 0, DEADLINE);
        if (text.length > 4000) {
            vm.expectRevert(Sidenotes.TextTooLong.selector);
            _direct(p);
        } else if (topic.length == 0 || topic.length > 200) {
            vm.expectRevert(Sidenotes.InvalidTargetLength.selector);
            _direct(p);
        } else {
            vm.recordLogs();
            _direct(p);
            _assertNote(p, 0, 0, 0);
            _assertTarget(p.topic, 100, 100, kind == 0 ? 1 : 0);
            _assertAuthor(bob, 1, 100);
            require(notes.lastGlobal() == 100);
        }
    }

    function testNoPayableReceiveOrFallback() public {
        vm.deal(address(this), 1 ether);
        Post memory p = _sample();
        _mustFail(abi.encodeCall(notes.post, (p.text, p.topic, p.parent, p.kind)), 1);
        _mustFail(
            abi.encodeCall(notes.postWithSig, (alice, p.text, p.topic, p.parent, p.kind, p.deadline, _sign(p))), 1
        );
        _mustFail(abi.encodeCall(notes.target, (keccak256(bytes(p.topic)))), 1);
        _mustFail(abi.encodeCall(notes.author, (alice)), 1);
        _mustFail(abi.encodeCall(notes.lastGlobal, ()), 1);
        _mustFail("", 0);
        _mustFail("", 1);
        _mustFail(hex"ffffffff", 0);
        _mustFail(hex"ffffffff", 1);
        require(address(notes).balance == 0 && notes.lastGlobal() == 0);
    }

    function _mustFail(bytes memory data, uint256 value) private {
        (bool success,) = address(notes).call{value: value}(data);
        require(!success, "unexpected call success");
    }
}

contract SidenotesStorageTest is SidenotesTest {
    function _targetSlot(string memory topic) private pure returns (bytes32) {
        return keccak256(abi.encode(keccak256(bytes(topic)), uint256(0)));
    }

    function _authorSlot(address writer) private pure returns (bytes32) {
        return keccak256(abi.encode(writer, uint256(1)));
    }

    function testOnlyThreePackedSlotsWrittenOnBothPaths() public {
        Post memory p = _sample();
        vm.record();
        _direct(p);
        _checkWrites(p, 100, 1);

        vm.roll(123);
        p.text = string(new bytes(4000));
        p.nonce = 1;
        vm.record();
        _relay(p, _sign(p));
        _checkWrites(p, 123, 2);
    }

    function _checkWrites(Post memory p, uint256 last, uint256 posts) private {
        bytes32 targetSlot = _targetSlot(p.topic);
        bytes32 authorSlot = _authorSlot(p.writer);
        bytes32 globalSlot = bytes32(uint256(2));
        (, bytes32[] memory writes) = vm.accesses(address(notes));
        for (uint256 i; i < writes.length; ++i) {
            require(writes[i] == targetSlot || writes[i] == authorSlot || writes[i] == globalSlot, "extra slot");
        }
        require(uint256(vm.load(address(notes), targetSlot)) == 100 | (last << 64) | (posts << 128), "target packing");
        require(uint256(vm.load(address(notes), authorSlot)) == posts | (last << 192), "author packing");
        require(uint256(vm.load(address(notes), globalSlot)) == last, "global packing");
    }

    function testBlockWidthAndOverflow() public {
        Post memory p = _sample();
        uint64 max = type(uint64).max;
        vm.roll(max);
        _direct(p);
        p.nonce = 1;
        vm.roll(uint256(max) + 1);
        vm.expectRevert(Sidenotes.BlockNumberOverflow.selector);
        _direct(p);
        _reject(p, _sign(p), Sidenotes.BlockNumberOverflow.selector);
        _assertTarget(p.topic, max, max, 1);
        _assertAuthor(alice, 1, max);
        require(notes.lastGlobal() == max);
    }

    function testNonceBoundaryAndRollback() public {
        Post memory p = _sample();
        p.nonce = type(uint192).max - 1;
        vm.store(address(notes), _authorSlot(alice), bytes32(p.nonce | (uint256(88) << 192)));
        vm.recordLogs();
        _relay(p, _sign(p));
        _assertNote(p, 0, 88, 0);
        vm.roll(101);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        _direct(p);
        _assertTarget(p.topic, 100, 100, 1);
        _assertAuthor(alice, type(uint192).max, 100);
        require(notes.lastGlobal() == 100);
    }

    function testOnlyKindZeroCanOverflowCount() public {
        Post memory p = _sample();
        uint128 max = type(uint128).max;
        uint256 packed = 61 | (uint256(88) << 64) | (uint256(max - 1) << 128);
        vm.store(address(notes), _targetSlot(p.topic), bytes32(packed));
        _direct(p);
        _assertTarget(p.topic, 61, 100, max);
        p.nonce = 1;
        vm.roll(101);
        bytes memory signature = _sign(p);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        _relay(p, signature);
        _assertTarget(p.topic, 61, 100, max);
        _assertAuthor(alice, 1, 100);
        require(notes.lastGlobal() == 100);
        p.kind = 1;
        vm.recordLogs();
        _relay(p, _sign(p));
        _assertNote(p, 100, 100, 100);
        _assertTarget(p.topic, 61, 101, max);
        _assertAuthor(alice, 2, 101);
    }
}
