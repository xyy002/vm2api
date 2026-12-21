/** Host, port and user taken from a pasted `ssh …` line, such as `ssh -p 2222 ibssh_…@ssh.instabox.sh`. */
export type SshTarget = { host: string; port: number | null; username: string }

// OpenSSH client options that take an argument (ssh(1) SYNOPSIS).
const OPTIONS_WITH_ARG = new Set('BbcDEeFIiJLlmOoPpQRSWw'.split(''))

/** Returns null when the text has no `user@host` destination. */
export function parseSshCommand(text: string): SshTarget | null {
  const tokens = shellWords(text)
  if (tokens[0] === 'ssh') tokens.shift()
  let port: number | null = null
  let loginName = ''
  let destination = ''
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]
    if (token === '--') {
      destination = tokens[i + 1] || ''
      break
    }
    if (!token.startsWith('-') || token.length < 2) {
      destination = token
      break
    }
    // Clustered flags such as `-tt` or `-vp2222`: the first option that takes an argument
    // consumes the rest of the token, or the next token.
    for (let j = 1; j < token.length; j++) {
      const flag = token[j]
      if (!OPTIONS_WITH_ARG.has(flag)) continue
      const value = token.slice(j + 1) || tokens[++i] || ''
      if (flag === 'p') port = toPort(value)
      if (flag === 'l') loginName = value
      if (flag === 'o') {
        const m = /^(\w+)\s*=?\s*(.*)$/.exec(value)
        const key = m?.[1].toLowerCase()
        if (key === 'port') port = toPort(m?.[2] || '')
        if (key === 'user') loginName = m?.[2] || ''
      }
      break
    }
  }
  if (!destination) return null
  let rest = destination
  let uriPort: number | null = null
  if (rest.startsWith('ssh://')) {
    rest = rest.slice('ssh://'.length).replace(/\/.*$/, '')
    const m = /^(.*@)?(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(rest)
    if (m) {
      rest = `${m[1] || ''}${m[2]}`
      uriPort = m[3] ? toPort(m[3]) : null
    }
  }
  const at = rest.lastIndexOf('@')
  const username = at >= 0 ? rest.slice(0, at) : loginName
  const host = (at >= 0 ? rest.slice(at + 1) : rest).replace(/^\[(.*)\]$/, '$1')
  if (!username || !host) return null
  return { host, port: uriPort ?? port, username }
}

/** Splits a pasted command line the way a POSIX shell would: quotes, backslashes, `\` + newline. */
function shellWords(text: string): string[] {
  const words: string[] = []
  let word = ''
  let inWord = false
  let quote: "'" | '"' | null = null
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote === "'") {
      if (c === "'") quote = null
      else word += c
      continue
    }
    if (quote === '"') {
      if (c === '"') quote = null
      else if (c === '\\' && /^["\\$`]$/.test(text[i + 1] ?? ''))
        word += text[++i]
      else if (c === '\\' && text[i + 1] === '\n') i++
      else word += c
      continue
    }
    if (c === '\\' && text[i + 1] === '\n') {
      i++
      continue
    }
    if (/\s/.test(c)) {
      if (inWord) words.push(word)
      word = ''
      inWord = false
      continue
    }
    inWord = true
    if (c === "'" || c === '"') quote = c
    else if (c === '\\' && i + 1 < text.length) word += text[++i]
    else word += c
  }
  if (inWord) words.push(word)
  return words
}

function toPort(value: string): number | null {
  const n = Number(value)
  return /^\d+$/.test(value) && n >= 1 && n <= 65535 ? n : null
}
