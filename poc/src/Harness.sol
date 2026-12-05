// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// Stands in for LeanPcs8288Verifier. verify() has the same effect as a successful verify8288BatchProfile:
/// it caches depsHash and claimCount in transient slots 0x8288/0x8289. A proof is accepted when it is the one
/// valid proof registered for that depsHash, which models the real property that matters here: a valid WHIR
/// proof is public calldata and verifies for whoever resubmits it.
contract MockVerifier {
    mapping(bytes32 => bytes32) public validProof;
    function register(bytes32 depsHash, bytes calldata proof) external { validProof[depsHash] = keccak256(proof); }
    function verify(bytes32 depsHash, uint32 claimCount, bytes calldata proof) external {
        require(validProof[depsHash] == keccak256(proof) && depsHash != bytes32(0), "invalid proof");
        assembly { tstore(0x8288, depsHash) tstore(0x8289, claimCount) }
    }
    function verifiedDepsHash() external view returns (bytes32 h) { assembly { h := tload(0x8288) } }
    function verifiedClaimCount() external view returns (uint256 c) { assembly { c := tload(0x8289) } }
    function isClaimApproved(bytes32) external pure returns (bool) { return false; }
}

interface IVerifier { function verify(bytes32, uint32, bytes calldata) external; }

/// The atomic "verify the batch, then settle the spend" call a user or relayer has to make, because the
/// verified depsHash lives only in transient storage for the rest of the transaction.
contract Settler {
    function settle(address verifier, bytes32 depsHash, bytes calldata proof, address pool, bytes calldata spendCall) external {
        IVerifier(verifier).verify(depsHash, 1, proof);
        (bool ok, bytes memory ret) = pool.call(spendCall);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
    }
    receive() external payable {}
}
