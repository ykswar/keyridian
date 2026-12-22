import { z } from 'zod';
import { badRequest } from '../errors.ts';

export function parse<T extends z.ZodType>(schema: T, value: unknown): z.infer<T> {
  const result = schema.safeParse(value ?? {});
  if (result.success) return result.data;
  const issue = result.error.issues[0];
  throw badRequest(issue.path.length ? `${issue.path.join('.')}: ${issue.message}` : issue.message);
}

export const text = (max: number) => z.string().trim().max(max).refine((s) => !/[\u0000-\u0008\u000b-\u001f]/.test(s), 'contains characters that are not allowed');
export const required = (max: number) => text(max).min(1, 'is required');
export const line = (max: number) => text(max).refine((s) => !/[\n\t]/.test(s), 'has to be a single line');
export const uuid = z.uuid();
export const idParam = z.object({ id: uuid });

export const newPassword = z.string().min(12, 'must have at least 12 characters').max(256);

export const isUniqueViolation = (error: unknown) => (error as { code?: string }).code === '23505';
export const isForeignKeyViolation = (error: unknown) => ['23503', '23001'].includes((error as { code?: string }).code ?? '');
