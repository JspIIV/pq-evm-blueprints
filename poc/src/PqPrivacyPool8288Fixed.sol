// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

interface ILeanPcs8288VerifierF {
    function verifiedDepsHash() external view returns (bytes32);
    function verifiedClaimCount() external view returns (uint256);
    function isClaimApproved(bytes32 claimHash) external view returns (bool);
}

/// @title PqPrivacyPool8288
/// @notice Post-quantum 2-in-2-out commitment-nullifier privacy pool settled via EIP-8288 + leanPCS.
/// @dev Replaces pairing-based Groth16/PLONK SNARK verification with O(1)/batch-amortized
///      DepClaim96 membership verification against LeanPcs8288Verifier's tstore(0x8288) depsHash.
contract PqPrivacyPool8288Fixed {
    uint32 public constant MODE_TAG_PRIVACY_SPEND = 0x00000004;
    uint256 public constant TREE_DEPTH = 20;

    ILeanPcs8288VerifierF public immutable verifier;
    bytes32 public immutable privacyCircuitVkHash;

    uint256 public nextLeafIndex;
    uint64 public currentEpoch;
    bytes32 public currentRoot;
    uint256 public totalPoolBalance;

    bytes32[TREE_DEPTH] public filledSubtrees;
    bytes32[TREE_DEPTH] public zeros;

    mapping(bytes32 => uint64) public historicalRoots; // root => epoch (0 = unknown)
    mapping(bytes32 => bool) public nullifiers;
    mapping(uint256 => uint256) public depositedAmountByIndex;

    error ZeroDeposit();
    error InvalidMerkleRoot();
    error DuplicateNullifierInput();
    error NullifierAlreadySpent();
    error InsufficientPoolBalance();
    error ClaimNotApproved();
    error InvalidBatchWitness();
    error TreeFull();
    error TransferFailed();
    error InvalidRecipient();

    event Deposit(bytes32 indexed commitment, uint256 indexed leafIndex, uint256 amount, bytes32 newRoot, uint64 epoch);
    event Spend2In2Out(
        bytes32 indexed merkleRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 cm0,
        bytes32 cm1,
        uint256 feeValue,
        bytes32 newRoot,
        uint64 newEpoch
    );

    constructor(address _verifier, bytes32 _privacyCircuitVkHash) {
        verifier = ILeanPcs8288VerifierF(_verifier);
        privacyCircuitVkHash = _privacyCircuitVkHash;

        bytes32 z = bytes32(0);
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            zeros[i] = z;
            filledSubtrees[i] = z;
            z = _hashPair(z, z);
        }
        currentRoot = z;
        currentEpoch = 1;
        historicalRoots[z] = 1;
    }

    function _hashPair(bytes32 left, bytes32 right) internal pure returns (bytes32 h) {
        assembly {
            mstore(0x00, left)
            mstore(0x20, right)
            h := keccak256(0x00, 0x40)
        }
    }

    function _insertLeaf(bytes32 leaf) internal returns (uint256 idx, bytes32 newRoot) {
        idx = nextLeafIndex;
        if (idx >= (1 << TREE_DEPTH)) revert TreeFull();
        nextLeafIndex = idx + 1;

        uint256 curIdx = idx;
        bytes32 curHash = leaf;
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            if ((curIdx & 1) == 0) {
                filledSubtrees[i] = curHash;
                curHash = _hashPair(curHash, zeros[i]);
            } else {
                curHash = _hashPair(filledSubtrees[i], curHash);
            }
            curIdx >>= 1;
        }
        newRoot = curHash;
    }

    /// @notice Deposits ETH into the post-quantum privacy pool and inserts a note commitment.
    function deposit(bytes32 commitment) external payable returns (uint256 leafIndex, bytes32 newRoot) {
        if (msg.value == 0) revert ZeroDeposit();
        totalPoolBalance += msg.value;

        (leafIndex, newRoot) = _insertLeaf(commitment);
        depositedAmountByIndex[leafIndex] = msg.value;
        currentRoot = newRoot;
        currentEpoch += 1;
        historicalRoots[newRoot] = currentEpoch;

        emit Deposit(commitment, leafIndex, msg.value, newRoot, currentEpoch);
    }

    /// @notice Constructs the canonical 96-byte DepClaim96 record for a 2-in-2-out privacy spend.
    function encodeSpendDepClaim96(
        bytes32 merkleRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 cm0,
        bytes32 cm1,
        uint256 feeValue,
        uint64 epoch,
        address feeRecipient
    ) public view returns (bytes memory claim96) {
        bytes32 preimageHash = keccak256(
            abi.encodePacked(merkleRoot, nf0, nf1, cm0, cm1, feeValue, feeRecipient)
        );
        claim96 = abi.encodePacked(
            privacyCircuitVkHash,
            address(this),
            MODE_TAG_PRIVACY_SPEND,
            preimageHash,
            epoch
        );
    }

    /// @notice Settles a post-quantum 2-in-2-out joinsplit spend verified against EIP-8288 depsHash.
    function spend2In2Out(
        bytes32 merkleRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 cm0,
        bytes32 cm1,
        uint256 feeValue,
        uint64 epoch,
        address payable feeRecipient,
        bool useDirectWitness,
        bytes calldata batchPrefix,
        bytes calldata batchSuffix
    ) external returns (bytes32 newRoot) {
        uint64 rootEpoch = historicalRoots[merkleRoot];
        if (rootEpoch == 0 || rootEpoch != epoch) revert InvalidMerkleRoot();
        if (nf0 == nf1) revert DuplicateNullifierInput();
        if (nullifiers[nf0] || nullifiers[nf1]) revert NullifierAlreadySpent();
        if (feeValue > totalPoolBalance) revert InsufficientPoolBalance();

        bytes memory claim96 = encodeSpendDepClaim96(
            merkleRoot,
            nf0,
            nf1,
            cm0,
            cm1,
            feeValue,
            epoch,
            feeRecipient
        );

        if (useDirectWitness || batchPrefix.length > 0 || batchSuffix.length > 0) {
            if (batchPrefix.length % 96 != 0 || batchSuffix.length % 96 != 0) {
                revert InvalidBatchWitness();
            }
            bytes32 approvedDeps = verifier.verifiedDepsHash();
            uint256 approvedCount = verifier.verifiedClaimCount();
            if (approvedDeps == bytes32(0)) revert ClaimNotApproved();
            if ((batchPrefix.length + 96 + batchSuffix.length) / 96 != approvedCount) {
                revert InvalidBatchWitness();
            }
            bytes32 computedDeps = keccak256(bytes.concat(batchPrefix, claim96, batchSuffix));
            if (computedDeps != approvedDeps) revert ClaimNotApproved();
        } else {
            if (!verifier.isClaimApproved(keccak256(claim96))) revert ClaimNotApproved();
        }

        // Record nullifiers & update pool state
        nullifiers[nf0] = true;
        nullifiers[nf1] = true;
        totalPoolBalance -= feeValue;

        _insertLeaf(cm0);
        (, newRoot) = _insertLeaf(cm1);
        currentRoot = newRoot;
        currentEpoch += 1;
        historicalRoots[newRoot] = currentEpoch;

        if (feeValue > 0) {
            if (feeRecipient == address(0)) revert InvalidRecipient();
            address payable to = feeRecipient;
            (bool sent, ) = to.call{value: feeValue}("");
            if (!sent) revert TransferFailed();
        }

        emit Spend2In2Out(merkleRoot, nf0, nf1, cm0, cm1, feeValue, newRoot, currentEpoch);
    }
}
