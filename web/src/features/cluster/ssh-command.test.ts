import { describe, expect, it } from 'vitest'
import { parseSshCommand } from './ssh-command'

describe('parseSshCommand', () => {
  it('reads an InstaBox token line', () => {
    expect(
      parseSshCommand(
        'ssh -p 2222 ibssh_example0token0placeholder00@ssh.instabox.sh'
      )
    ).toEqual({
      host: 'ssh.instabox.sh',
      port: 2222,
      username: 'ibssh_example0token0placeholder00',
    })
  })

  it('reads a line without a port or the leading ssh', () => {
    expect(parseSshCommand('root@203.0.113.12')).toEqual({
      host: '203.0.113.12',
      port: null,
      username: 'root',
    })
  })

  it('skips options and their arguments', () => {
    expect(
      parseSshCommand(
        'ssh -i ~/.ssh/id -o Port=2200 -tt -l admin vps.example.net uptime'
      )
    ).toEqual({ host: 'vps.example.net', port: 2200, username: 'admin' })
    expect(parseSshCommand('ssh -vp2222 u@h')).toEqual({
      host: 'h',
      port: 2222,
      username: 'u',
    })
  })

  it('reads ssh:// URIs, IPv6 included', () => {
    expect(parseSshCommand('ssh ssh://u@h.example:2022')).toEqual({
      host: 'h.example',
      port: 2022,
      username: 'u',
    })
    expect(parseSshCommand('ssh://u@[2001:db8::1]:2022')).toEqual({
      host: '2001:db8::1',
      port: 2022,
      username: 'u',
    })
  })

  it('honours shell quoting and line continuations', () => {
    expect(
      parseSshCommand('ssh -i "/Users/a b/key" -o \'Port 2200\' "u@h.example"')
    ).toEqual({ host: 'h.example', port: 2200, username: 'u' })
    expect(parseSshCommand("ssh -o 'User=admin' -p '2222' h")).toEqual({
      host: 'h',
      port: 2222,
      username: 'admin',
    })
    expect(parseSshCommand('ssh -p 2222 \\\n  u@h')).toEqual({
      host: 'h',
      port: 2222,
      username: 'u',
    })
    expect(parseSshCommand('ssh -i a\\ b u@h')).toEqual({
      host: 'h',
      port: null,
      username: 'u',
    })
  })

  it('returns null without a user', () => {
    expect(parseSshCommand('ssh -p 22 host.example')).toBeNull()
    expect(parseSshCommand('')).toBeNull()
  })
})
