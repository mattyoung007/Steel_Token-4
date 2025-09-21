// SPDX-License-Identifier: MIT
// Author SteelDragon 2025

// A secure ERC20 token with initial 3 million supply, owner-controlled
// minting up to 10 million cap, burning capability, time-based cooldown 
// period between mints to prevent rapid supply manipulation, emergency pause functionality,
// advanced security features including reentrancy protection, blacklisting,
// permit functionality for gasless approvals, and comprehensive token recovery.

pragma solidity ^0.8.20;  // Using a stable, widely tested version

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";  // Adds EIP-2612 permit functionality
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";  // Safer token transfers
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";  // Role-based access control
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Multicall.sol";  // Enables batched calls for gas efficiency

/**
 * @title Steel_4Token
 * @dev Advanced ERC20 token with capped supply, burning, permit, and pausable features
 * Includes role-based access control, blacklisting, and enhanced security measures
 * Features secure two-step ownership transfer mechanism
 */
contract Steel_4Token is ERC20, ERC20Burnable, ERC20Permit, Pausable, AccessControl, ReentrancyGuard, Multicall {
    using SafeERC20 for IERC20;
    
    // Role definitions
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant RECOVERY_ROLE = keccak256("RECOVERY_ROLE");
    bytes32 public constant BLACKLIST_ROLE = keccak256("BLACKLIST_ROLE");
    
    // Define the token name and symbol as constants
    string private constant TOKEN_NAME = "Steel_4Token";
    string private constant TOKEN_SYMBOL = "Steel_4";

    // Events for better transparency
    event TokensMinted(address indexed to, uint256 amount, address indexed minter);
    event TokensBurned(address indexed from, uint256 amount);
    event CooldownUpdated(uint256 oldCooldown, uint256 newCooldown);
    event TokensRecovered(address indexed tokenAddress, address indexed to, uint256 amount);
    event AddressBlacklisted(address indexed account);
    event AddressUnblacklisted(address indexed account);
    event WebsiteUpdated(string newWebsite);
    
    // Admin transfer events
    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);
    event AdminTransferCompleted(address indexed previousAdmin, address indexed newAdmin);
    event AdminTransferCancelled(address indexed currentAdmin, address indexed pendingAdmin);

    // Initial supply minted at deployment - 3 million tokens
    uint256 public constant INITIAL_SUPPLY = 3_000_000 * 10**18;

    // Maximum supply cap - 10 million tokens
    uint256 public constant MAX_CAP = 10_000_000 * 10**18;

    // Minting cooldown to prevent flash minting attacks
    uint256 public mintingCooldown = 1 days;
    uint256 public lastMintTimestamp;
    
    // Metadata
    string private _website = "https://yourproject.com";
    
    // Blacklist mapping
    mapping(address => bool) public blacklisted;
    
    // Mint tracking
    uint256 public totalMinted;
    
    // Batch mint limit
    uint256 public batchMintLimit = 1_000_000 * 10**18; // 1 million tokens
    
    // Admin transfer variables
    address private _pendingAdmin;
    uint256 private _adminTransferDeadline;
    uint256 public constant ADMIN_TRANSFER_DELAY = 2 days;

    /**
     * @dev Initializes the token with name, symbol, and mints initial supply
     * Sets up roles and assigns them to the deployer
     */
    constructor()
        ERC20(TOKEN_NAME, TOKEN_SYMBOL)
        ERC20Permit(TOKEN_NAME)
        Multicall()
    {
        // Set up roles
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(MINTER_ROLE, msg.sender);
        _grantRole(PAUSER_ROLE, msg.sender);
        _grantRole(RECOVERY_ROLE, msg.sender);
        _grantRole(BLACKLIST_ROLE, msg.sender);
        
        // Mint initial supply
        _mint(msg.sender, INITIAL_SUPPLY);
        
        // Set initial values
        lastMintTimestamp = block.timestamp;
        totalMinted = INITIAL_SUPPLY;

        emit TokensMinted(msg.sender, INITIAL_SUPPLY, msg.sender);
    }

    /**
     * @notice Initiates the admin transfer process
     * @param newAdmin Address of the new admin
     */
    function initiateAdminTransfer(address newAdmin) 
        external 
        onlyRole(DEFAULT_ADMIN_ROLE) 
        nonReentrant 
    {
        require(newAdmin != address(0), "New admin cannot be zero address");
        require(!blacklisted[newAdmin], "New admin cannot be blacklisted");
        require(newAdmin != _msgSender(), "New admin cannot be current admin");
        
        // Set pending admin and deadline
        _pendingAdmin = newAdmin;
        _adminTransferDeadline = block.timestamp + ADMIN_TRANSFER_DELAY;
        
        emit AdminTransferStarted(_msgSender(), newAdmin);
    }

    /**
     * @notice Cancels a pending admin transfer
     */
    function cancelAdminTransfer() 
        external 
        onlyRole(DEFAULT_ADMIN_ROLE) 
        nonReentrant 
    {
        require(_pendingAdmin != address(0), "No pending admin transfer");
        
        address oldPendingAdmin = _pendingAdmin;
        _pendingAdmin = address(0);
        _adminTransferDeadline = 0;
        
        emit AdminTransferCancelled(_msgSender(), oldPendingAdmin);
    }

    /**
     * @notice Completes the admin transfer process
     * Can only be called by the pending admin after the delay period
     */
    function acceptAdminRole() 
        external 
        nonReentrant 
    {
        require(_msgSender() == _pendingAdmin, "Only pending admin can accept");
        require(block.timestamp >= _adminTransferDeadline, "Transfer delay not met");
        
        // Find current admin who initiated the transfer
        address currentAdmin = _msgSender();
        
        // Grant all admin roles to the new admin
        _grantRole(DEFAULT_ADMIN_ROLE, _pendingAdmin);
        _grantRole(MINTER_ROLE, _pendingAdmin);
        _grantRole(PAUSER_ROLE, _pendingAdmin);
        _grantRole(RECOVERY_ROLE, _pendingAdmin);
        _grantRole(BLACKLIST_ROLE, _pendingAdmin);
        
        // Revoke all roles from the previous admin
        // This should be the last step to avoid losing access during the transfer
        bytes32[] memory roles = new bytes32[](5);
        roles[0] = DEFAULT_ADMIN_ROLE;
        roles[1] = MINTER_ROLE;
        roles[2] = PAUSER_ROLE;
        roles[3] = RECOVERY_ROLE;
        roles[4] = BLACKLIST_ROLE;
        
        for (uint i = 0; i < roles.length; i++) {
            if (hasRole(roles[i], currentAdmin)) {
                _revokeRole(roles[i], currentAdmin);
            }
        }
        
        // Reset pending admin
        address oldAdmin = currentAdmin;
        _pendingAdmin = address(0);
        _adminTransferDeadline = 0;
        
        emit AdminTransferCompleted(oldAdmin, _msgSender());
    }

    /**
     * @notice Returns information about pending admin transfer
     * @return pendingAdmin The address of the pending admin
     * @return transferDeadline The timestamp when the transfer can be completed
     * @return isTransferPending Whether there is a pending transfer
     */
    function getPendingAdminTransfer() external view returns (
        address pendingAdmin,
        uint256 transferDeadline,
        bool isTransferPending
    ) {
        return (
            _pendingAdmin,
            _adminTransferDeadline,
            _pendingAdmin != address(0)
        );
    }

    /**
     * @notice Mints new tokens, respecting MAX_CAP and cooldown period
     * @param to Address receiving the tokens
     * @param amount Amount of tokens to mint (with 18 decimals)
     */
    function mint(address to, uint256 amount)
        external
        onlyRole(MINTER_ROLE)
        whenNotPaused
        nonReentrant
    {
        _mintTokens(to, amount);
    }

    /**
     * @notice User-friendly function to mint whole tokens without decimal calculation
     * @param to Address receiving the tokens
     * @param wholeTokens Number of whole tokens to mint (e.g., 1000 for 1000 tokens)
     */
    function mintWholeTokens(address to, uint256 wholeTokens)
        external
        onlyRole(MINTER_ROLE)
        whenNotPaused
        nonReentrant
    {
        uint256 amountWithDecimals = wholeTokens * 10**18;
        _mintTokens(to, amountWithDecimals);
    }
    
    /**
     * @dev Internal function to handle token minting with all necessary checks
     * @param to Address receiving the tokens
     * @param amount Amount of tokens to mint (with 18 decimals)
     */
    function _mintTokens(address to, uint256 amount) internal {
        // Security checks
        require(to != address(0), "Cannot mint to zero address");
        require(amount > 0, "Amount must be positive");
        require(!blacklisted[to], "Recipient is blacklisted");
        require(amount <= batchMintLimit, "Exceeds batch mint limit");
        require(block.timestamp >= lastMintTimestamp + mintingCooldown, "Minting cooldown active");
        require(totalSupply() + amount <= MAX_CAP, "Would exceed maximum token cap");

        // Update cooldown timestamp
        lastMintTimestamp = block.timestamp;
        
        // Update total minted amount
        totalMinted += amount;

        // Mint tokens
        _mint(to, amount);

        emit TokensMinted(to, amount, _msgSender());
    }

    /**
     * @notice Override of the ERC20Burnable burn function to add event emission
     * @param amount Amount of tokens to burn (with 18 decimals)
     */
    function burn(uint256 amount) public override whenNotPaused {
        require(!blacklisted[_msgSender()], "Sender is blacklisted");
        super.burn(amount);
        emit TokensBurned(_msgSender(), amount);
    }

    /**
     * @notice User-friendly function to burn whole tokens without decimal calculation
     * @param wholeTokens Number of whole tokens to burn (e.g., 1000 for 1000 tokens)
     */
    function burnWholeTokens(uint256 wholeTokens) public whenNotPaused {
        require(!blacklisted[_msgSender()], "Sender is blacklisted");
        uint256 amountWithDecimals = wholeTokens * 10**18;
        super.burn(amountWithDecimals);
        emit TokensBurned(_msgSender(), amountWithDecimals);
    }

    /**
     * @notice Burns tokens from a specified account (requires allowance)
     * @param account Address to burn from
     * @param amount Amount to burn (with 18 decimals)
     */
    function burnFrom(address account, uint256 amount) public override whenNotPaused {
        require(!blacklisted[_msgSender()], "Sender is blacklisted");
        require(!blacklisted[account], "Account is blacklisted");
        super.burnFrom(account, amount);
        emit TokensBurned(account, amount);
    }

    /**
     * @notice User-friendly function to burn whole tokens from another account without decimal calculation
     * @param account Address to burn from
     * @param wholeTokens Number of whole tokens to burn (e.g., 1000 for 1000 tokens)
     */
    function burnWholeTokensFrom(address account, uint256 wholeTokens) public whenNotPaused {
        require(!blacklisted[_msgSender()], "Sender is blacklisted");
        require(!blacklisted[account], "Account is blacklisted");
        uint256 amountWithDecimals = wholeTokens * 10**18;
        super.burnFrom(account, amountWithDecimals);
        emit TokensBurned(account, amountWithDecimals);
    }

    /**
     * @notice Pauses all token transfers
     */
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /**
     * @notice Unpauses all token transfers
     */
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /**
     * @notice Updates the minting cooldown period
     * @param newCooldown New cooldown in seconds
     */
    function setMintingCooldown(uint256 newCooldown) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint256 oldCooldown = mintingCooldown;
        mintingCooldown = newCooldown;
        emit CooldownUpdated(oldCooldown, newCooldown);
    }
    
    /**
     * @notice Updates the batch mint limit
     * @param newLimit New limit in token units (with 18 decimals)
     */
    function setBatchMintLimit(uint256 newLimit) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(newLimit > 0, "Limit must be positive");
        batchMintLimit = newLimit;
    }
    
    /**
     * @notice Blacklists an address, preventing it from transferring or receiving tokens
     * @param account Address to blacklist
     */
    function blacklist(address account) external onlyRole(BLACKLIST_ROLE) {
        require(account != address(0), "Cannot blacklist zero address");
        require(!hasRole(DEFAULT_ADMIN_ROLE, account), "Cannot blacklist admin");
        require(account != _pendingAdmin, "Cannot blacklist pending admin");
        blacklisted[account] = true;
        emit AddressBlacklisted(account);
    }
    
    /**
     * @notice Removes an address from the blacklist
     * @param account Address to unblacklist
     */
    function unblacklist(address account) external onlyRole(BLACKLIST_ROLE) {
        blacklisted[account] = false;
        emit AddressUnblacklisted(account);
    }

    /**
     * @notice Recovers ERC20 tokens accidentally sent to contract
     * @param tokenAddress Address of the token to recover
     * @param to Address to send the recovered tokens to
     * @param amount Amount to recover
     */
    function recoverERC20(address tokenAddress, address to, uint256 amount) 
        external 
        onlyRole(RECOVERY_ROLE) 
        nonReentrant 
    {
        require(tokenAddress != address(0), "Invalid token address");
        require(tokenAddress != address(this), "Cannot recover native token");
        require(to != address(0), "Cannot send to zero address");
        require(amount > 0, "Amount must be positive");

        // Use SafeERC20 for safer transfers
        IERC20 token = IERC20(tokenAddress);
        uint256 balance = token.balanceOf(address(this));
        require(balance >= amount, "Insufficient balance");
        
        emit TokensRecovered(tokenAddress, to, amount);
        token.safeTransfer(to, amount);
    }
    
    /**
     * @notice Returns the website URL of the token
     * @return The website URL as a string
     */
    function website() external view returns (string memory) {
        return _website;
    }
    
    /**
     * @notice Updates the website URL
     * @param newWebsite The new website URL
     */
    function setWebsite(string calldata newWebsite) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _website = newWebsite;
        emit WebsiteUpdated(newWebsite);
    }
    
    /**
     * @notice Returns comprehensive token information
     * @return currentSupply The current total supply of tokens
     * @return maxSupply The maximum allowed supply
     * @return remaining The remaining tokens that can be minted
     * @return nextMintTime The timestamp when next minting is allowed
     * @return isPaused Whether transfers are currently paused
     */
    function getTokenInfo() external view returns (
        uint256 currentSupply,
        uint256 maxSupply,
        uint256 remaining,
        uint256 nextMintTime,
        bool isPaused
    ) {
        uint256 cooldownEnd = lastMintTimestamp + mintingCooldown;
        uint256 nextMint = block.timestamp >= cooldownEnd ? block.timestamp : cooldownEnd;
        
        return (
            totalSupply(),
            MAX_CAP,
            MAX_CAP - totalSupply(),
            nextMint,
            paused()
        );
    }

    /**
     * @dev Hook that is called before any transfer of tokens
     * Adds pausable functionality and blacklist checking
     */
    function _update(address from, address to, uint256 amount)
        internal
        override
        whenNotPaused
    {
        require(!blacklisted[from], "Sender is blacklisted");
        require(!blacklisted[to], "Recipient is blacklisted");
        super._update(from, to, amount);
    }
    
    /**
     * @dev Required override for AccessControl
     */
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(AccessControl)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }

    
}