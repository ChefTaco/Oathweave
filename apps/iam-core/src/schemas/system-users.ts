import { z } from 'zod'

/**
 * Linux accounts a system login may never be mapped to: root and the accounts a distribution or
 * its services own. Mapping a person to one of them would hand over that account's standing on
 * every host, whatever the person's own permissions say.
 */
export const RESERVED_LINUX_USERNAMES: ReadonlySet<string> = new Set([
  'root', 'toor', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail', 'news', 'uucp', 'proxy',
  'www-data', 'backup', 'list', 'irc', 'gnats', 'nobody', 'nogroup', 'adm', 'operator', 'shutdown', 'halt',
  'sshd', 'messagebus', 'syslog', 'uuidd', 'tcpdump', 'tss', 'landscape', 'polkitd', 'dnsmasq', 'ntp',
  'chrony', 'postfix', 'docker', 'wheel', 'sudo', 'admin', 'staff',
])
const RESERVED_LINUX_USERNAME_PREFIXES = ['systemd-', 'systemd_']

export function isReservedLinuxUsername(name: string): boolean {
  return RESERVED_LINUX_USERNAMES.has(name) || RESERVED_LINUX_USERNAME_PREFIXES.some((prefix) => name.startsWith(prefix)) || name === 'systemd'
}

export const CreateSystemUserSchema = z.object({
  userId: z.string().min(1),
  linuxUsername: z.string().min(1).max(32).regex(/^[a-z][a-z0-9_-]*$/)
    .refine((name) => !isReservedLinuxUsername(name), { message: 'This Linux username is reserved for the system' }),
  sudoEnabled: z.boolean().default(false),
  sshPublicKey: z.string().optional(),
  authorizedHosts: z.array(z.string()).default([]),
})

export const UpdateSystemUserSchema = z.object({
  sudoEnabled: z.boolean().optional(),
  sshPublicKey: z.string().nullable().optional(),
  authorizedHosts: z.array(z.string()).optional(),
})

export const SystemLoginCheckSchema = z.object({
  linuxUsername: z.string().min(1),
  clientIp: z.string(),
  hostName: z.string().min(1),
  agentToken: z.string().min(1),
})
