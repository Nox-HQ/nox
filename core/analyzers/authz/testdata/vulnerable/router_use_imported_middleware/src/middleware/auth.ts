import { Request, Response, NextFunction } from 'express';
import { verifyToken } from '../services/auth';

// Authentication, not authorization: the 403 is for a disabled account and the
// role is copied onto the request, not checked against any record.
export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const user = await verifyToken(req.cookies?.token);
  if (!user) return res.status(401).json({ error: 'unauthenticated' });
  if (!user.isActive) return res.status(403).json({ error: 'disabled' });
  req.user = { id: user.id, role: user.role };
  next();
}
