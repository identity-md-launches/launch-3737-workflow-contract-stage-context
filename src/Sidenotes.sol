// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.26;

/// @notice An event index for public notes. All kinds share the same history and nonce.
contract Sidenotes {
    struct Target {
        uint64 first;
        uint64 last;
        uint128 count;
    }

    struct Author {
        uint192 nonce;
        uint64 last;
    }

    // The external post parameters share these ABI names. Private helpers handle all index updates.
    mapping(bytes32 targetHash => Target) public target;
    mapping(address account => Author) public author;
    uint64 public lastGlobal;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant POST_TYPEHASH = keccak256(
        "Post(address author,string text,string target,bytes32 parent,uint8 kind,uint256 nonce,uint256 deadline)"
    );
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    uint256 private constant HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    error ZeroAuthor();
    error TextTooLong();
    error InvalidTargetLength();
    error Expired();
    error InvalidSignature();
    error BlockNumberOverflow();

    event Note(
        bytes32 indexed id,
        address indexed author,
        bytes32 indexed targetHash,
        bytes32 parent,
        uint8 kind,
        uint64 prevBlock,
        uint64 prevAuthorBlock,
        uint64 prevGlobalBlock,
        uint256 nonce,
        string target,
        string text
    );

    /// @notice Post as the caller, consuming the same nonce as a sponsored post.
    function post(string calldata text, string calldata target, bytes32 parent, uint8 kind) external {
        _validate(msg.sender, text, target);
        _publish(msg.sender, text, target, parent, kind);
    }

    /// @notice Anyone can relay a signed Post up to and including its deadline.
    function postWithSig(
        address author,
        string calldata text,
        string calldata target,
        bytes32 parent,
        uint8 kind,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _validate(author, text, target);
        if (block.timestamp > deadline) revert Expired();
        bytes32 digest = _digest(author, text, target, parent, kind, deadline);
        if (!_isValidSignature(author, digest, signature)) revert InvalidSignature();
        _publish(author, text, target, parent, kind);
    }

    function _validate(address writer, string calldata text, string calldata topic) private pure {
        if (writer == address(0)) revert ZeroAuthor();
        if (bytes(text).length > 4000) revert TextTooLong();
        if (bytes(topic).length == 0 || bytes(topic).length > 200) revert InvalidTargetLength();
    }

    function _digest(
        address writer,
        string calldata text,
        string calldata topic,
        bytes32 parent,
        uint8 kind,
        uint256 deadline
    ) private view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("Sidenotes"), keccak256("1"), block.chainid, address(this))
        );
        bytes32 message = keccak256(
            abi.encode(
                POST_TYPEHASH,
                writer,
                keccak256(bytes(text)),
                keccak256(bytes(topic)),
                parent,
                kind,
                uint256(author[writer].nonce),
                deadline
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _isValidSignature(address writer, bytes32 digest, bytes calldata signature) private view returns (bool) {
        uint256 codeLength = writer.code.length;
        if (codeLength != 0) {
            // EIP-7702 (0xef0100 || delegate) retains the author's key alongside ERC-1271.
            if (codeLength == 23 && bytes3(writer.code) == 0xef0100 && _isValidECDSA(writer, digest, signature)) {
                return true;
            }

            bytes memory data = abi.encodeWithSelector(ERC1271_MAGIC, digest, signature);
            bool success;
            bytes32 result;
            // Only copy one ABI word, even if the wallet returns or reverts with more.
            assembly ("memory-safe") {
                success := staticcall(gas(), writer, add(data, 32), mload(data), 0, 32)
                if lt(returndatasize(), 32) { success := 0 }
                result := mload(0)
            }
            return success && result == bytes32(ERC1271_MAGIC);
        }

        return _isValidECDSA(writer, digest, signature);
    }

    function _isValidECDSA(address writer, bytes32 digest, bytes calldata signature) private pure returns (bool) {
        if (signature.length != 65) return false;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if ((v != 27 && v != 28) || uint256(s) > HALF_ORDER) return false;
        // Invalid r or s recovers address(0), already excluded by _validate.
        return ecrecover(digest, v, r, s) == writer;
    }

    function _publish(address writer, string calldata text, string calldata topic, bytes32 parent, uint8 kind) private {
        if (block.number > type(uint64).max) revert BlockNumberOverflow();
        uint64 height = uint64(block.number);
        bytes32 targetHash = keccak256(bytes(topic));
        // Snapshot all three predecessors. Signature validation can only make static calls.
        Target memory prior = target[targetHash];
        Author memory account = author[writer];
        uint64 prevGlobalBlock = lastGlobal;
        bytes32 id = keccak256(abi.encode(block.chainid, address(this), writer, uint256(account.nonce)));

        // Zero marks an unseen target. Any kind can set its first block.
        uint64 first = prior.first == 0 ? height : prior.first;
        // Both additions are checked at the width of the corresponding storage field.
        target[targetHash] = Target(first, height, prior.count + (kind == 0 ? 1 : 0));
        author[writer] = Author(account.nonce + 1, height);
        lastGlobal = height;

        emit Note(
            id, writer, targetHash, parent, kind, prior.last, account.last, prevGlobalBlock, account.nonce, topic, text
        );
    }
}
