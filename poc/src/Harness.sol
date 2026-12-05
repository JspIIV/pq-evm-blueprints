// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// Sound stand-in for a post-quantum verifier: accepts exactly the (key, message, signature) triples the key
/// holder produced (registered here by the test, as a signing oracle would).
contract MockPqVerifier {
    mapping(bytes32 => bool) public signed;
    function sign(bytes calldata publicKey, bytes32 message, bytes calldata signature) external {
        signed[keccak256(abi.encode(publicKey, message, signature))] = true;
    }
    function verify(bytes calldata publicKey, bytes32 message, bytes calldata signature) external view returns (bool) {
        return signed[keccak256(abi.encode(publicKey, message, signature))];
    }
}

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function mint(address to, uint256 a) external { balanceOf[to] += a; }
    function approve(address s, uint256 a) external returns (bool) { allowance[msg.sender][s] = a; return true; }
    function transferFrom(address f, address t, uint256 a) external returns (bool) {
        allowance[f][msg.sender] -= a; balanceOf[f] -= a; balanceOf[t] += a; return true;
    }
}

interface IERC1271 { function isValidSignature(bytes32, bytes calldata) external view returns (bytes4); }

/// Signature-transfer pattern of Permit2 `permitTransferFrom`: the signed struct carries token, amount,
/// spender, nonce and deadline under the spender contract's EIP-712 domain, but not the owner, which the
/// caller supplies and which is checked only through `owner.isValidSignature(digest, sig)`.
contract SignatureTransfer {
    bytes32 public immutable DOMAIN_SEPARATOR = keccak256(abi.encode(
        keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
        keccak256("SignatureTransfer"), block.chainid, address(this)));
    bytes32 constant PERMIT_TYPEHASH = keccak256(
        "PermitTransferFrom(address token,uint256 amount,address spender,uint256 nonce,uint256 deadline)");
    mapping(address => mapping(uint256 => bool)) public nonceUsed;   // per owner, as in Permit2

    function digest(address token, uint256 amount, address spender, uint256 nonce, uint256 deadline)
        public view returns (bytes32)
    {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR,
            keccak256(abi.encode(PERMIT_TYPEHASH, token, amount, spender, nonce, deadline))));
    }

    function permitTransferFrom(address token, uint256 amount, uint256 nonce, uint256 deadline,
        address owner, address to, bytes calldata sig) external
    {
        require(block.timestamp <= deadline, "expired");
        require(!nonceUsed[owner][nonce], "nonce");
        nonceUsed[owner][nonce] = true;
        bytes32 d = digest(token, amount, msg.sender, nonce, deadline);
        require(IERC1271(owner).isValidSignature(d, sig) == 0x1626ba7e, "bad sig");
        MockToken(token).transferFrom(owner, to, amount);
    }
}
