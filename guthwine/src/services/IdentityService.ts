/**
 * Guthwine - Identity Service
 * Manages agent identities using Decentralized Identifiers (DIDs)
 */

import { PrismaClient } from '@prisma/client';
import { v4 as uuidv4 } from 'uuid';
import { VaultService } from './VaultService.js';
import type { AgentIdentity, AgentRegistration } from '../types/index.js';

export class IdentityService {
  private prisma: PrismaClient;
  private vault: VaultService;

  constructor(prisma: PrismaClient, vault: VaultService) {
    this.prisma = prisma;
    this.vault = vault;
  }

  /**
   * Generate a Guthwine DID from a unique identifier
   */
  private generateDid(uniqueId: string): string {
    return `did:guthwine:${uniqueId}`;
  }

  /**
   * Register a new agent and generate its identity
   */
  async registerAgent(registration: AgentRegistration): Promise<AgentIdentity> {
    const uniqueId = uuidv4().replace(/-/g, '');
    const did = this.generateDid(uniqueId);
    
    // Generate key pair
    const { publicKey, privateKey } = this.vault.generateKeyPair();

    // Store agent in database
    const agent = await this.prisma.agent.create({
      data: {
        did,
        name: registration.name,
        description: registration.description,
        publicKey,
        ownerDid: registration.ownerDid,
        isFrozen: false,
      },
    });

    // Store private key securely
    await this.vault.storeAgentPrivateKey(did, privateKey);

    // Initialize reputation score
    await this.prisma.reputationScore.create({
      data: {
        agentId: agent.id,
      },
    });

    return {
      id: agent.id,
      did: agent.did,
      name: agent.name,
      description: agent.description ?? undefined,
      publicKey: agent.publicKey,
      ownerDid: agent.ownerDid ?? undefined,
      isFrozen: agent.isFrozen,
      createdAt: agent.createdAt,
    };
  }

  /**
   * Get agent by DID
   */
  async getAgentByDid(did: string): Promise<AgentIdentity | null> {
    const agent = await this.prisma.agent.findUnique({
      where: { did },
    });

    if (!agent) {
      return null;
    }

    return {
      id: agent.id,
      did: agent.did,
      name: agent.name,
      description: agent.description ?? undefined,
      publicKey: agent.publicKey,
      ownerDid: agent.ownerDid ?? undefined,
      isFrozen: agent.isFrozen,
      createdAt: agent.createdAt,
    };
  }

  /**
   * Get agent by ID
   */
  async getAgentById(id: string): Promise<AgentIdentity | null> {
    const agent = await this.prisma.agent.findUnique({
      where: { id },
    });

    if (!agent) {
      return null;
    }

    return {
      id: agent.id,
      did: agent.did,
      name: agent.name,
      description: agent.description ?? undefined,
      publicKey: agent.publicKey,
      ownerDid: agent.ownerDid ?? undefined,
      isFrozen: agent.isFrozen,
      createdAt: agent.createdAt,
    };
  }

  /**
   * Freeze an agent (Kill Switch)
   */
  async freezeAgent(did: string, reason: string): Promise<boolean> {
    try {
      await this.prisma.agent.update({
        where: { did },
        data: { isFrozen: true },
      });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Unfreeze an agent
   */
  async unfreezeAgent(did: string): Promise<boolean> {
    try {
      await this.prisma.agent.update({
        where: { did },
        data: { isFrozen: false },
      });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Check if an agent is frozen
   */
  async isAgentFrozen(did: string): Promise<boolean> {
    const agent = await this.prisma.agent.findUnique({
      where: { did },
      select: { isFrozen: true },
    });
    return agent?.isFrozen ?? true; // Default to frozen if not found
  }

  /**
   * Check if global freeze is active
   */
  async isGlobalFreezeActive(): Promise<boolean> {
    const config = await this.prisma.globalConfig.findUnique({
      where: { key: 'global_freeze' },
    });
    return config?.value === 'true';
  }

  /**
   * Set global freeze state
   */
  async setGlobalFreeze(frozen: boolean): Promise<void> {
    await this.prisma.globalConfig.upsert({
      where: { key: 'global_freeze' },
      update: { value: frozen.toString() },
      create: { key: 'global_freeze', value: frozen.toString() },
    });
  }

  /**
   * List all agents
   */
  async listAgents(options?: { ownerDid?: string; includesFrozen?: boolean }): Promise<AgentIdentity[]> {
    const where: any = {};
    
    if (options?.ownerDid) {
      where.ownerDid = options.ownerDid;
    }
    
    if (!options?.includesFrozen) {
      where.isFrozen = false;
    }

    const agents = await this.prisma.agent.findMany({ where });

    return agents.map((agent) => ({
      id: agent.id,
      did: agent.did,
      name: agent.name,
      description: agent.description ?? undefined,
      publicKey: agent.publicKey,
      ownerDid: agent.ownerDid ?? undefined,
      isFrozen: agent.isFrozen,
      createdAt: agent.createdAt,
    }));
  }

  /**
   * Verify agent ownership chain
   */
  async verifyOwnershipChain(agentDid: string, rootOwnerDid: string): Promise<boolean> {
    let currentDid = agentDid;
    const visited = new Set<string>();

    while (currentDid && !visited.has(currentDid)) {
      if (currentDid === rootOwnerDid) {
        return true;
      }

      visited.add(currentDid);
      const agent = await this.getAgentByDid(currentDid);
      
      if (!agent || !agent.ownerDid) {
        return false;
      }

      currentDid = agent.ownerDid;
    }

    return false;
  }

  /**
   * Get agent's reputation score
   */
  async getReputationScore(did: string): Promise<{
    complianceScore: number;
    errorRate: number;
    totalTransactions: number;
  } | null> {
    const agent = await this.prisma.agent.findUnique({
      where: { did },
      include: { reputationScore: true },
    });

    if (!agent?.reputationScore) {
      return null;
    }

    return {
      complianceScore: agent.reputationScore.complianceScore,
      errorRate: agent.reputationScore.errorRate,
      totalTransactions: agent.reputationScore.totalTransactions,
    };
  }

  /**
   * Update agent's reputation after a transaction
   */
  async updateReputation(did: string, success: boolean): Promise<void> {
    const agent = await this.prisma.agent.findUnique({
      where: { did },
      include: { reputationScore: true },
    });

    if (!agent?.reputationScore) {
      return;
    }

    const newTotal = agent.reputationScore.totalTransactions + 1;
    const newSuccessful = agent.reputationScore.successfulTransactions + (success ? 1 : 0);
    const newFailed = agent.reputationScore.failedTransactions + (success ? 0 : 1);
    const newErrorRate = (newFailed / newTotal) * 100;
    const newComplianceScore = Math.max(0, 100 - newErrorRate * 2);

    await this.prisma.reputationScore.update({
      where: { agentId: agent.id },
      data: {
        totalTransactions: newTotal,
        successfulTransactions: newSuccessful,
        failedTransactions: newFailed,
        errorRate: newErrorRate,
        complianceScore: newComplianceScore,
        lastUpdated: new Date(),
      },
    });
  }
}
