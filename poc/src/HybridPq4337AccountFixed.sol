// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/*
 * Reference baselines for the `pq-rollup-consensus-and-accounts` blueprint (W3-D).
 *
 *   1. PqHashOnionSeedRatchet  - hash-onion (Keccak-256 preimage chain) randomness ratchet for
 *                                rollup validator / committee selection, in two variants:
 *                                  (a) single-tip `advanceSeed`            (W3D.HashOnionSeedRatchet)
 *                                  (b) slot-indexed `advanceSeedSlotIndexed` (zero ordering bias)
 *   2. HybridPq4337Account     - ERC-4337 (EntryPoint v0.7 `PackedUserOperation`) smart account that
 *                                requires ECDSA AND a post-quantum signature until a one-way
 *                                `sunsetEcdsa()` fuse is blown, after which ONLY the post-quantum
 *                                signature is accepted              (W3D.Erc4337HybridSunsetAccount)
 *
 * These are unaudited research baselines published so that gas / refinement claims have a
 * concrete, compilable starting point. They are NOT production code.
 */

// =====================================================================================
// 1. Hash-onion seed ratchet
// =====================================================================================

/// @notice Keccak-256 hash-onion randomness ratchet.
///
/// Each operator commits, ahead of time, to the tip `t_0 = H^n(s)` of a hash chain
/// `s -> H(s) -> ... -> H^n(s)`. To advance a queue's seed it reveals the next preimage `p`
/// with `H(p) == tip`; the tip becomes `p`, and the queue seed becomes
/// `keccak256(DOMAIN || seed || p)`.
///
/// Bias surface (what W3D.HashOnionSeedRatchet formalizes):
///   - Single queue: the revealed value is uniquely determined by the commitment
///     (preimage resistance + chain uniqueness), so the operator's only freedom is
///     publish-or-withhold (<= 1 bit per reveal, 0 bits of grinding).
///   - k >= 2 queues sharing one chain (`advanceSeed`): the operator chooses WHICH queue
///     consumes which of its next k preimages, i.e. up to k! orderings.
///   - Slot-indexed leaves (`advanceSeedSlotIndexed`): each slot has exactly one admissible
///     preimage, committed at Merkle POSITION `slot - startSlot` of a fixed-depth per-operator
///     tree, and it must be revealed in that exact slot. Every queue advanced in that slot
///     consumes the same preimage, so the ordering freedom is removed (only publish-or-withhold
///     remains).
///
///     The tree MUST be position-bound. With sorted-pair ("commutative") hashing an operator can
///     place two leaves for the same slot in one root and pick either at reveal time, which
///     restores one bit of choice per slot.
contract PqHashOnionSeedRatchetUnused {
    /// @dev Domain tag for the seed update `keccak256(SEED_DOMAIN || seed || preimage)`.
    bytes32 public constant SEED_DOMAIN = keccak256("W3D.PqHashOnionSeedRatchet.seed.v1");
    /// @dev Domain tag for slot-indexed leaves
    ///      `keccak256(LEAF_DOMAIN || chainid || this || operator || slot || preimage)`.
    bytes32 public constant LEAF_DOMAIN = keccak256("W3D.PqHashOnionSeedRatchet.leaf.v1");

    /// @notice Seconds per slot used by the slot-indexed variant.
    uint256 public immutable slotSeconds;
    /// @notice Timestamp of slot 0.
    uint256 public immutable genesisTime;
    /// @notice Fixed depth of every operator's slot tree (covers `2**treeDepth` slots).
    uint256 public immutable treeDepth;

    /// @notice Current hash-onion tip per operator (single-tip variant).
    mapping(address operator => bytes32 tip) public operatorTip;
    /// @notice Per-operator position-bound Merkle root over slot-indexed leaves.
    mapping(address operator => bytes32 root) public operatorSlotRoot;
    /// @notice Slot committed at leaf position 0 of the operator's tree.
    mapping(address operator => uint64 startSlot) public operatorStartSlot;
    /// @notice Current seed per queue.
    mapping(bytes32 queueId => bytes32 seed) public queueSeed;
    /// @notice Last slot (+1) at which each queue was advanced by the slot-indexed path.
    mapping(bytes32 queueId => uint64 nextSlot) public queueNextSlot;

    event OperatorRegistered(address indexed operator, bytes32 tip, bytes32 slotRoot, uint64 startSlot);
    event SeedAdvanced(bytes32 indexed queueId, address indexed operator, bytes32 newSeed);

    error AlreadyRegistered();
    error ZeroCommitment();
    error BadPreimage();
    error WrongSlot();
    error SlotAlreadyUsed();
    error BadMerkleProof();
    error SlotOutOfRange();
    error BadConfig();

    constructor(uint256 slotSeconds_, uint256 genesisTime_, uint256 treeDepth_) {
        if (slotSeconds_ == 0 || genesisTime_ > block.timestamp || treeDepth_ == 0 || treeDepth_ > 32) {
            revert BadConfig();
        }
        slotSeconds = slotSeconds_;
        genesisTime = genesisTime_;
        treeDepth = treeDepth_;
    }

    /// @notice One-shot commitment to a hash-onion tip and/or a slot-leaf Merkle root.
    /// @dev A production deployment gates this behind staking / an operator registry and
    ///      rotates roots per epoch; the reference keeps it permissionless and write-once so
    ///      commitments can never be swapped after observing a seed.
    function registerOperator(bytes32 tip, bytes32 slotRoot, uint64 startSlot) external {
        if (operatorTip[msg.sender] != bytes32(0) || operatorSlotRoot[msg.sender] != bytes32(0)) {
            revert AlreadyRegistered();
        }
        if (tip == bytes32(0) && slotRoot == bytes32(0)) revert ZeroCommitment();
        operatorTip[msg.sender] = tip;
        operatorSlotRoot[msg.sender] = slotRoot;
        operatorStartSlot[msg.sender] = startSlot;
        emit OperatorRegistered(msg.sender, tip, slotRoot, startSlot);
    }

    /// @notice Single-tip ratchet: reveal the next preimage of the caller's hash onion.
    /// @dev Hot path: 1 keccak over 32 bytes, 1 keccak over 96 bytes, 2 SLOAD + 2 SSTORE.
    ///      Exposes k! ordering freedom when one chain feeds k >= 2 queues (see contract doc).
    function advanceSeed(bytes32 queueId, bytes32 preimage) external returns (bytes32 newSeed) {
        bytes32 tip = operatorTip[msg.sender];
        if (tip == bytes32(0) || keccak256(abi.encodePacked(preimage)) != tip) revert BadPreimage();
        operatorTip[msg.sender] = preimage;
        newSeed = keccak256(abi.encodePacked(SEED_DOMAIN, queueSeed[queueId], preimage));
        queueSeed[queueId] = newSeed;
        emit SeedAdvanced(queueId, msg.sender, newSeed);
    }

    /// @notice Slot-indexed ratchet: reveal the unique preimage committed for `slot`.
    /// @dev `slot` must equal the current slot, so neither timing nor queue assignment is a free
    ///      choice. The proof is a fixed-length (`treeDepth`) path for leaf index
    ///      `slot - startSlot`; bit `i` of the index selects left (0) / right (1) at level `i`.
    function advanceSeedSlotIndexed(
        bytes32 queueId,
        uint64 slot,
        bytes32 preimage,
        bytes32[] calldata merkleProof
    ) external returns (bytes32 newSeed) {
        if (slot != currentSlot()) revert WrongSlot();
        if (slot < queueNextSlot[queueId]) revert SlotAlreadyUsed();

        bytes32 root = operatorSlotRoot[msg.sender];
        uint64 start = operatorStartSlot[msg.sender];
        if (slot < start || uint256(slot - start) >> treeDepth != 0) revert SlotOutOfRange();
        if (root == bytes32(0) || merkleProof.length != treeDepth) revert BadMerkleProof();
        bytes32 leaf = slotLeaf(msg.sender, slot, preimage);
        if (!_verifyPositionalMerkle(merkleProof, root, leaf, slot - start)) revert BadMerkleProof();

        queueNextSlot[queueId] = slot + 1;
        newSeed = keccak256(abi.encodePacked(SEED_DOMAIN, queueSeed[queueId], preimage));
        queueSeed[queueId] = newSeed;
        emit SeedAdvanced(queueId, msg.sender, newSeed);
    }

    /// @notice Current slot index relative to `genesisTime`.
    function currentSlot() public view returns (uint64) {
        return uint64((block.timestamp - genesisTime) / slotSeconds);
    }

    /// @notice Leaf committed in `operatorSlotRoot` at position `slot - startSlot`.
    /// @dev Binds chain id and this contract so roots cannot be replayed across deployments.
    function slotLeaf(address operator, uint64 slot, bytes32 preimage) public view returns (bytes32) {
        return keccak256(abi.encode(LEAF_DOMAIN, block.chainid, address(this), operator, slot, preimage));
    }

    function _verifyPositionalMerkle(bytes32[] calldata proof, bytes32 root, bytes32 leaf, uint256 index)
        private
        pure
        returns (bool)
    {
        bytes32 h = leaf;
        uint256 len = proof.length;
        for (uint256 i; i < len; ++i) {
            h = ((index >> i) & 1) == 0 ? _hashPair(h, proof[i]) : _hashPair(proof[i], h);
        }
        return h == root;
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32 r) {
        assembly ("memory-safe") {
            mstore(0x00, a)
            mstore(0x20, b)
            r := keccak256(0x00, 0x40)
        }
    }
}

// =====================================================================================
// 2. Hybrid ECDSA + post-quantum ERC-4337 account with irreversible ECDSA sunset
// =====================================================================================

/// @notice Pluggable post-quantum signature verifier (e.g. a SPHINCS- / leanSPHINCS verifier).
/// @dev MUST be a pure function of its inputs (no storage reads) to satisfy ERC-7562 validation
///      rules for unstaked accounts.
interface IPqSignatureVerifierF {
    function verify(bytes calldata publicKey, bytes32 message, bytes calldata signature)
        external
        view
        returns (bool);
}

/// @notice ERC-4337 EntryPoint v0.7 packed user operation.
struct PackedUserOperationF {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @notice Hybrid (ECDSA AND post-quantum) ERC-4337 account with a one-way ECDSA sunset fuse.
///
/// Authorization rule (identical for `validateUserOp` and ERC-1271 `isValidSignature`):
///   - `ecdsaRetired == false`: signature = abi.encode(bytes ecdsaSig, bytes pqSig); BOTH
///     `ecrecover(hash, ecdsaSig) == ecdsaOwner` AND `pqVerifier.verify(pqPubKey, hash, pqSig)`.
///   - `ecdsaRetired == true` : signature = pqSig; ONLY `pqVerifier.verify(...)` is checked.
///
/// There is no ECDSA-only path at any time: no owner-only admin functions, no guardian
/// recovery, no modules, no fallback handler, no delegatecall, no upgrade hook. Every state
/// change is `onlySelf`, i.e. reachable only through `execute` after a validated user op.
///
/// Deployment note (EIP-7702): this code must be deployed as a regular contract account. If an
/// EOA instead delegates to it via EIP-7702, that EOA's secp256k1 key can still originate
/// transactions and re-delegate, which no contract logic can prevent; retiring that path needs
/// protocol support (e.g. EIP-8298-style code migration + EIP-3607).
contract HybridPq4337AccountFixed {
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;
    /// @dev secp256k1n / 2, for EIP-2 low-s enforcement.
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public immutable entryPoint;
    IPqSignatureVerifierF public immutable pqVerifier;

    /// @notice Legacy ECDSA co-signer; zeroed when the fuse is blown.
    address public ecdsaOwner;
    /// @notice Post-quantum public key passed to `pqVerifier`.
    bytes public pqPubKey;
    /// @notice One-way fuse. Once true, there is no code path that sets it back to false.
    bool public ecdsaRetired;

    event EcdsaSunset();
    event PqKeyRotated(bytes newPqPubKey);
    event EcdsaOwnerRotated(address newOwner);

    error NotEntryPoint();
    error NotSelf();
    error EcdsaAlreadyRetired();
    error ZeroAddress();
    error EmptyPqKey();

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    constructor(address entryPoint_, IPqSignatureVerifierF pqVerifier_, address ecdsaOwner_, bytes memory pqPubKey_) {
        if (entryPoint_ == address(0) || address(pqVerifier_) == address(0) || ecdsaOwner_ == address(0)) {
            revert ZeroAddress();
        }
        if (pqPubKey_.length == 0) revert EmptyPqKey();
        entryPoint = entryPoint_;
        pqVerifier = pqVerifier_;
        ecdsaOwner = ecdsaOwner_;
        pqPubKey = pqPubKey_;
    }

    receive() external payable {}

    // ---------------------------------------------------------------- ERC-4337

    /// @notice ERC-4337 validation. Returns 1 (not revert) on signature failure, per spec.
    function validateUserOp(PackedUserOperationF calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        validationData = _isAuthorized(userOpHash, userOp.signature) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
        if (missingAccountFunds != 0) {
            // Prefund; failure is the EntryPoint's to detect, as in the reference SimpleAccount.
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            ok;
        }
    }

    /// @notice Execute a call. Only the EntryPoint (post-validation) or the account itself.
    function execute(address target, uint256 value, bytes calldata data) external {
        if (msg.sender != entryPoint && msg.sender != address(this)) revert NotEntryPoint();
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    // ---------------------------------------------------------------- ERC-1271

    /// @notice ERC-1271 off-chain / contract signature check, same hybrid rule as user ops.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        // Fix: bind the ERC-1271 digest to this account and chain before checking either signature.
        return _isAuthorized(erc1271Digest(hash), signature) ? ERC1271_MAGIC : ERC1271_INVALID;
    }

    bytes32 internal constant ERC1271_DOMAIN = keccak256("HybridPq4337Account.ERC1271.v1");

    /// @notice The digest both keys sign for an ERC-1271 check: the app hash bound to chain and account.
    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_DOMAIN, block.chainid, address(this), hash));
    }

    // ---------------------------------------------------------------- Admin (onlySelf)

    /// @notice Blow the one-way fuse: from now on only the post-quantum signature authorizes.
    /// @dev Reachable only via `execute` from a user op that passed the HYBRID check.
    function sunsetEcdsa() external onlySelf {
        if (ecdsaRetired) revert EcdsaAlreadyRetired();
        ecdsaRetired = true;
        delete ecdsaOwner;
        emit EcdsaSunset();
    }

    /// @notice Rotate the post-quantum key (hybrid-authorized before sunset, PQ-only after).
    function rotatePqKey(bytes calldata newPqPubKey) external onlySelf {
        if (newPqPubKey.length == 0) revert EmptyPqKey();
        pqPubKey = newPqPubKey;
        emit PqKeyRotated(newPqPubKey);
    }

    /// @notice Rotate the ECDSA co-signer. Impossible after sunset.
    function rotateEcdsaOwner(address newOwner) external onlySelf {
        if (ecdsaRetired) revert EcdsaAlreadyRetired();
        if (newOwner == address(0)) revert ZeroAddress();
        ecdsaOwner = newOwner;
        emit EcdsaOwnerRotated(newOwner);
    }

    // ---------------------------------------------------------------- Internal

    function _isAuthorized(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        if (ecdsaRetired) {
            return _pqValid(hash, signature);
        }
        (bytes memory ecdsaSig, bytes memory pqSig) = _decodeHybrid(signature);
        if (ecdsaSig.length == 0) return false;
        return _ecdsaValid(hash, ecdsaSig) && _pqValidMem(hash, pqSig);
    }

    /// @dev Non-reverting decode of abi.encode(bytes, bytes); returns empty sigs on malformed input.
    function _decodeHybrid(bytes calldata signature)
        internal
        pure
        returns (bytes memory ecdsaSig, bytes memory pqSig)
    {
        if (signature.length < 0x80) return (ecdsaSig, pqSig);
        uint256 offA = uint256(bytes32(signature[0x00:0x20]));
        uint256 offB = uint256(bytes32(signature[0x20:0x40]));
        if (offA > signature.length - 0x20 || offB > signature.length - 0x20) return (ecdsaSig, pqSig);
        uint256 lenA = uint256(bytes32(signature[offA:offA + 0x20]));
        uint256 lenB = uint256(bytes32(signature[offB:offB + 0x20]));
        if (lenA > signature.length - offA - 0x20 || lenB > signature.length - offB - 0x20) {
            return (ecdsaSig, pqSig);
        }
        ecdsaSig = signature[offA + 0x20:offA + 0x20 + lenA];
        pqSig = signature[offB + 0x20:offB + 0x20 + lenB];
    }

    function _ecdsaValid(bytes32 hash, bytes memory sig) internal view returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) return false;
        address signer = ecrecover(hash, v, r, s);
        return signer != address(0) && signer == ecdsaOwner;
    }

    function _pqValid(bytes32 hash, bytes calldata pqSig) internal view returns (bool) {
        return pqVerifier.verify(pqPubKey, hash, pqSig);
    }

    function _pqValidMem(bytes32 hash, bytes memory pqSig) internal view returns (bool) {
        return pqVerifier.verify(pqPubKey, hash, pqSig);
    }
}
