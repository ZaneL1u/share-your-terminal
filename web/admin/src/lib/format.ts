export function formatTime(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? "未知" : date.toLocaleString("zh-CN", { hour12: false })
}

/** Parses a decimal uint64 string; invalid input counts as zero. */
export function parseBytes(value: string): bigint {
  return /^[0-9]+$/.test(value) ? BigInt(value) : 0n
}

const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]

/** Human-readable binary size, e.g. 178.1 KiB. The exact value is shown alongside. */
export function formatBytes(value: bigint): string {
  if (value < 1024n) return `${value} B`
  let unit = 0
  let scaled = value
  while (scaled >= 1024n * 1024n && unit < units.length - 2) {
    scaled /= 1024n
    unit += 1
  }
  const amount = Number(scaled) / 1024
  return `${amount >= 100 ? amount.toFixed(0) : amount.toFixed(1)} ${units[unit + 1]}`
}

export function exactBytes(value: bigint | string): string {
  return `${value} B`
}
