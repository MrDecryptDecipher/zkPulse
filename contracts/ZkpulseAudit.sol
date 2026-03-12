// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ZkpulseAudit {
    address public owner;

    struct ThreatEvent {
        uint256 timestamp;
        string containerId;
        string actionTaken;
        uint256 memoryPeak;
        bytes32 proofHash;
    }

    // Mapping from an incremental ID to the ThreatEvent
    mapping(uint256 => ThreatEvent) public threatEvents;
    uint256 public eventCount;

    event ThreatMitigated(
        uint256 indexed eventId,
        uint256 timestamp,
        string containerId,
        string actionTaken,
        uint256 memoryPeak,
        bytes32 proofHash
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only the Sentinel Node can record events");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @dev Records a new threat mitigation event onto the blockchain.
     * @param _containerId The identifier of the compromised container.
     * @param _actionTaken The mitigation action executing (e.g., ACTION_KILL_CONTAINER).
     * @param _memoryPeak The peak memory usage that triggered the heuristic.
     * @param _proofHash The SHA256 hash of the STARK proof.
     */
    function recordThreat(
        string memory _containerId,
        string memory _actionTaken,
        uint256 _memoryPeak,
        bytes32 _proofHash
    ) external onlyOwner {
        uint256 eventId = eventCount++;
        
        ThreatEvent memory newEvent = ThreatEvent({
            timestamp: block.timestamp,
            containerId: _containerId,
            actionTaken: _actionTaken,
            memoryPeak: _memoryPeak,
            proofHash: _proofHash
        });

        threatEvents[eventId] = newEvent;

        emit ThreatMitigated(
            eventId,
            block.timestamp,
            _containerId,
            _actionTaken,
            _memoryPeak,
            _proofHash
        );
    }
}
