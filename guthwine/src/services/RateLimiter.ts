/**
 * Guthwine - Rate Limiter Service
 * Flash crash prevention through sliding window rate limiting
 */

import { PrismaClient } from '@prisma/client';
import type { RateLimitConfig, RateLimitStatus } from '../types/index.js';

export class RateLimiter {
  private prisma: PrismaClient;
  private defaultConfig: RateLimitConfig;

  constructor(prisma: PrismaClient, config?: Partial<RateLimitConfig>) {
    this.prisma = prisma;
    this.defaultConfig = {
      windowSizeMs: config?.windowSizeMs || 60000, // 1 minute default
      maxAmount: config?.maxAmount || 100, // $100 default per window
      maxTransactions: config?.maxTransactions || 10, // 10 transactions per window
    };
  }

  /**
   * Check if a transaction would exceed rate limits
   */
  async checkLimit(
    agentDid: string,
    amount: number,
    config?: Partial<RateLimitConfig>
  ): Promise<RateLimitStatus> {
    const effectiveConfig = { ...this.defaultConfig, ...config };
    const now = new Date();
    const windowStart = new Date(now.getTime() - effectiveConfig.windowSizeMs);

    // Get agent
    const agent = await this.prisma.agent.findUnique({
      where: { did: agentDid },
      select: { id: true },
    });

    if (!agent) {
      return {
        isLimited: true,
        currentSpend: 0,
        transactionCount: 0,
        windowReset: now,
        remainingBudget: 0,
      };
    }

    // Get current window data
    const windowData = await this.prisma.rateLimitWindow.findFirst({
      where: {
        agentId: agent.id,
        windowStart: { gte: windowStart },
      },
      orderBy: { windowStart: 'desc' },
    });

    const currentSpend = windowData?.totalSpent || 0;
    const transactionCount = windowData?.transactionCount || 0;
    const remainingBudget = effectiveConfig.maxAmount - currentSpend;

    // Check if adding this transaction would exceed limits
    const wouldExceedAmount = currentSpend + amount > effectiveConfig.maxAmount;
    const wouldExceedCount = transactionCount + 1 > effectiveConfig.maxTransactions;
    const isLimited = wouldExceedAmount || wouldExceedCount;

    return {
      isLimited,
      currentSpend,
      transactionCount,
      windowReset: new Date(windowStart.getTime() + effectiveConfig.windowSizeMs),
      remainingBudget: Math.max(0, remainingBudget),
    };
  }

  /**
   * Record a transaction in the rate limit window
   */
  async recordTransaction(
    agentDid: string,
    amount: number,
    config?: Partial<RateLimitConfig>
  ): Promise<void> {
    const effectiveConfig = { ...this.defaultConfig, ...config };
    const now = new Date();
    const windowStart = new Date(now.getTime() - effectiveConfig.windowSizeMs);
    const windowEnd = new Date(now.getTime() + effectiveConfig.windowSizeMs);

    // Get agent
    const agent = await this.prisma.agent.findUnique({
      where: { did: agentDid },
      select: { id: true },
    });

    if (!agent) {
      throw new Error(`Agent not found: ${agentDid}`);
    }

    // Find or create current window
    const existingWindow = await this.prisma.rateLimitWindow.findFirst({
      where: {
        agentId: agent.id,
        windowStart: { gte: windowStart },
      },
      orderBy: { windowStart: 'desc' },
    });

    if (existingWindow) {
      // Update existing window
      await this.prisma.rateLimitWindow.update({
        where: { id: existingWindow.id },
        data: {
          totalSpent: existingWindow.totalSpent + amount,
          transactionCount: existingWindow.transactionCount + 1,
        },
      });
    } else {
      // Create new window
      await this.prisma.rateLimitWindow.create({
        data: {
          agentId: agent.id,
          windowStart: now,
          windowEnd,
          totalSpent: amount,
          transactionCount: 1,
        },
      });
    }

    // Clean up old windows
    await this.cleanupOldWindows(agent.id, windowStart);
  }

  /**
   * Clean up old rate limit windows
   */
  private async cleanupOldWindows(agentId: string, cutoff: Date): Promise<void> {
    await this.prisma.rateLimitWindow.deleteMany({
      where: {
        agentId,
        windowEnd: { lt: cutoff },
      },
    });
  }

  /**
   * Get rate limit status for an agent
   */
  async getStatus(agentDid: string, config?: Partial<RateLimitConfig>): Promise<RateLimitStatus> {
    return this.checkLimit(agentDid, 0, config);
  }

  /**
   * Reset rate limit for an agent (admin function)
   */
  async resetLimit(agentDid: string): Promise<void> {
    const agent = await this.prisma.agent.findUnique({
      where: { did: agentDid },
      select: { id: true },
    });

    if (!agent) {
      throw new Error(`Agent not found: ${agentDid}`);
    }

    await this.prisma.rateLimitWindow.deleteMany({
      where: { agentId: agent.id },
    });
  }

  /**
   * Get spending history for an agent
   */
  async getSpendingHistory(
    agentDid: string,
    hours: number = 24
  ): Promise<{ timestamp: Date; amount: number; count: number }[]> {
    const agent = await this.prisma.agent.findUnique({
      where: { did: agentDid },
      select: { id: true },
    });

    if (!agent) {
      return [];
    }

    const cutoff = new Date(Date.now() - hours * 60 * 60 * 1000);

    const windows = await this.prisma.rateLimitWindow.findMany({
      where: {
        agentId: agent.id,
        windowStart: { gte: cutoff },
      },
      orderBy: { windowStart: 'asc' },
    });

    return windows.map((w) => ({
      timestamp: w.windowStart,
      amount: w.totalSpent,
      count: w.transactionCount,
    }));
  }

  /**
   * Check for anomalous spending patterns
   */
  async detectAnomalies(
    agentDid: string,
    config?: {
      velocityThreshold?: number; // Transactions per minute
      amountThreshold?: number; // Amount per minute
      lookbackMinutes?: number;
    }
  ): Promise<{
    isAnomalous: boolean;
    reasons: string[];
    metrics: {
      velocity: number;
      amountPerMinute: number;
      totalInLookback: number;
    };
  }> {
    const velocityThreshold = config?.velocityThreshold || 5;
    const amountThreshold = config?.amountThreshold || 500;
    const lookbackMinutes = config?.lookbackMinutes || 5;

    const agent = await this.prisma.agent.findUnique({
      where: { did: agentDid },
      select: { id: true },
    });

    if (!agent) {
      return {
        isAnomalous: false,
        reasons: [],
        metrics: { velocity: 0, amountPerMinute: 0, totalInLookback: 0 },
      };
    }

    const cutoff = new Date(Date.now() - lookbackMinutes * 60 * 1000);

    const windows = await this.prisma.rateLimitWindow.findMany({
      where: {
        agentId: agent.id,
        windowStart: { gte: cutoff },
      },
    });

    const totalTransactions = windows.reduce((sum, w) => sum + w.transactionCount, 0);
    const totalAmount = windows.reduce((sum, w) => sum + w.totalSpent, 0);
    
    const velocity = totalTransactions / lookbackMinutes;
    const amountPerMinute = totalAmount / lookbackMinutes;

    const reasons: string[] = [];

    if (velocity > velocityThreshold) {
      reasons.push(
        `High transaction velocity: ${velocity.toFixed(2)}/min (threshold: ${velocityThreshold})`
      );
    }

    if (amountPerMinute > amountThreshold) {
      reasons.push(
        `High spending rate: $${amountPerMinute.toFixed(2)}/min (threshold: $${amountThreshold})`
      );
    }

    return {
      isAnomalous: reasons.length > 0,
      reasons,
      metrics: {
        velocity,
        amountPerMinute,
        totalInLookback: totalAmount,
      },
    };
  }
}
