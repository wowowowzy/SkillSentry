import type { FastifyInstance } from "fastify";
import { LIMITS } from "@skillsecurity/shared";
import { requireUser } from "../http/errors.js";
import type { AppDeps } from "../context.js";
import { getGuestQuota, getQuota } from "../services/quota.js";

export function registerMeRoutes(app: FastifyInstance, deps: AppDeps): void {
  app.get("/api/me", async (request) => {
    if (!request.user) return { user: null, quota: null };
    const quota = request.isGuest
      ? getGuestQuota(deps.sqlite, request.ip, LIMITS.GUEST_QUOTA_DAILY)
      : getQuota(deps.db, request.user.id, request.user.quotaDaily);
    return {
      user: {
        id: request.user.id,
        name: request.user.name,
        email: request.user.email,
        role: request.user.role,
        plan: request.user.plan,
      },
      quota,
    };
  });

  app.get("/api/me/quota", async (request) => {
    const user = requireUser(request.user);
    return request.isGuest
      ? getGuestQuota(deps.sqlite, request.ip, LIMITS.GUEST_QUOTA_DAILY)
      : getQuota(deps.db, user.id, user.quotaDaily);
  });
}
