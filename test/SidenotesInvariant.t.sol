// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

import {Sidenotes} from "../src/Sidenotes.sol";
import {SidenotesTest} from "./SidenotesTest.sol";
import {DigestWallet} from "./Wallet.t.sol";

contract SidenotesHandler is SidenotesTest {
    enum Action {
        Direct,
        Sponsored,
        Tampered,
        Expired,
        EmptyTarget
    }

    DigestWallet private immutable wallet = new DigestWallet();
    address[3] private writers;
    string[3] private topics = ["X", "x", "x\x00"];

    // Independent history of accepted inputs. Heights repeat when posts share a block.
    uint64[][3] private byWriter;
    uint64[][3] private byTopic;
    uint128[3] private kindZero;
    uint64 private height = 100;
    uint64 private last;
    uint256 private emitted;
    string private failure;

    constructor() {
        setUp();
        writers = [alice, bob, address(wallet)];
    }

    function direct(uint8 writer, uint8 topic, uint8 kind, uint8 gap, bytes32 body) external {
        _step(Action.Direct, writer, topic, kind, gap, body);
    }

    function sponsored(uint8 writer, uint8 topic, uint8 kind, uint8 gap, bytes32 body) external {
        _step(Action.Sponsored, writer, topic, kind, gap, body);
    }

    function rejected(uint8 mode, uint8 writer, uint8 topic, uint8 kind, uint8 gap, bytes32 body) external {
        Action action = mode % 3 == 0 ? Action.Tampered : mode % 3 == 1 ? Action.Expired : Action.EmptyTarget;
        _step(action, writer, topic, kind, gap, body);
    }

    function _step(Action action, uint8 writer, uint8 topic, uint8 kind, uint8 gap, bytes32 body) private {
        writer %= 3;
        topic %= 3;
        // Exercise common kinds often while retaining the full uint8 range.
        if (body[0] < 0x80) kind %= 3;
        height += gap % 2 == 0 ? 0 : uint64(gap);
        vm.roll(height);
        vm.warp(1000 + 12 * (height - 100));

        // Foundry can discard reverting handler calls. Surface any unexpected revert
        // or failed receipt check to the invariant instead.
        try this.execute(action, writer, topic, kind, body) {
            if (action == Action.Direct || action == Action.Sponsored) {
                byWriter[writer].push(height);
                byTopic[topic].push(height);
                if (kind == 0) ++kindZero[topic];
                last = height;
                ++emitted;
            }
        } catch Error(string memory reason) {
            failure = string.concat("failed step: ", reason);
        } catch {
            failure = "unexpected handler revert";
        }
    }

    function execute(Action action, uint8 writer, uint8 topic, uint8 kind, bytes32 body) external {
        require(msg.sender == address(this));
        Post memory p = Post(
            writers[writer],
            string(abi.encodePacked(body)),
            topics[topic],
            keccak256(abi.encode(body)),
            kind,
            byWriter[writer].length,
            block.timestamp
        );
        if (action == Action.EmptyTarget) {
            p.topic = "";
            vm.recordLogs();
            vm.expectRevert(Sidenotes.InvalidTargetLength.selector);
            _direct(p);
            require(vm.getRecordedLogs().length == 0, "log for empty target");
            return;
        }

        if (action == Action.Direct) {
            vm.recordLogs();
            _direct(p);
        } else {
            if (action == Action.Expired) --p.deadline;
            bytes memory proof = _authorize(p);
            if (action == Action.Expired) {
                _reject(p, proof, Sidenotes.Expired.selector);
                return;
            }
            if (action == Action.Tampered) {
                p.kind ^= 1;
                _reject(p, proof, Sidenotes.InvalidSignature.selector);
                return;
            }
            vm.recordLogs();
            _relay(p, proof);
        }
        _assertNote(p, _tail(byTopic[topic]), _tail(byWriter[writer]), last);
    }

    function _authorize(Post memory p) private returns (bytes memory) {
        if (p.writer == address(wallet)) {
            bytes memory proof = abi.encodePacked(p.parent);
            wallet.approveDigest(_digest(p), proof);
            return proof;
        }
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(p.writer == alice ? ALICE_KEY : BOB_KEY, _digest(p));
        return abi.encodePacked(r, s, v);
    }

    function _tail(uint64[] storage blocks) private view returns (uint64) {
        return blocks.length == 0 ? 0 : blocks[blocks.length - 1];
    }

    function checkIndexes() external view {
        require(bytes(failure).length == 0, failure);
        uint256 totalNonces;
        for (uint256 i; i < writers.length; ++i) {
            (uint192 nonce, uint64 latest) = notes.author(writers[i]);
            require(nonce == byWriter[i].length && latest == _tail(byWriter[i]), "wrong author history");
            totalNonces += nonce;
            uint64[] storage blocks = byTopic[i];
            _assertTarget(topics[i], blocks.length == 0 ? 0 : blocks[0], _tail(blocks), kindZero[i]);
        }
        require(totalNonces == emitted, "nonces disagree with receipt count");
        require(notes.lastGlobal() == last, "wrong global head");
        _assertAuthor(sponsor, 0, 0);
        _assertTarget("", 0, 0, 0);
    }
}

/// forge-config: default.invariant.runs = 128
/// forge-config: default.invariant.depth = 32
contract SidenotesInvariantTest {
    SidenotesHandler private handler;

    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    function setUp() public {
        handler = new SidenotesHandler();
    }

    function targetContracts() external view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() external view returns (FuzzSelector[] memory targets) {
        bytes4[] memory actions = new bytes4[](3);
        actions[0] = handler.direct.selector;
        actions[1] = handler.sponsored.selector;
        actions[2] = handler.rejected.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), actions);
    }

    function invariant_onlyPublishedNotesAdvanceAnyIndex() public view {
        handler.checkIndexes();
    }
}
