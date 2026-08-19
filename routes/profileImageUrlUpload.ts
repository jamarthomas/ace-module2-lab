/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import net from 'node:net'
import dns from 'node:dns/promises'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateOrLocalIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(p => parseInt(p, 10))
  if (parts.length !== 4 || parts.some(isNaN)) {
    return true
  }
  const [o1, o2, o3, o4] = parts
  if (o1 === 127) return true
  if (o1 === 10) return true
  if (o1 === 172 && (o2 >= 16 && o2 <= 31)) return true
  if (o1 === 192 && o2 === 168) return true
  if (o1 === 169 && o2 === 254) return true
  if (o1 === 0) return true
  if (o1 === 100 && (o2 >= 64 && o2 <= 127)) return true
  if (o1 === 198 && (o2 >= 18 && o2 <= 19)) return true
  if (o1 >= 224) return true
  return false
}

function isPrivateOrLocalIPv6 (ip: string): boolean {
  const normalized = ip.toLowerCase().trim()
  if (normalized === '::1' || normalized === '::') {
    return true
  }
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true
  }
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) {
    return true
  }
  if (normalized.startsWith('::ffff:')) {
    const ipv4Part = normalized.substring(7)
    if (net.isIP(ipv4Part) === 4) {
      return isPrivateOrLocalIPv4(ipv4Part)
    }
  }
  return false
}

async function isSafeHost (hostname: string): Promise<boolean> {
  const lowerHost = hostname.toLowerCase().trim()
  if (lowerHost === 'localhost' || lowerHost.endsWith('.localhost')) {
    return false
  }

  const ipType = net.isIP(lowerHost)
  if (ipType === 4) {
    return !isPrivateOrLocalIPv4(lowerHost)
  }
  if (ipType === 6) {
    return !isPrivateOrLocalIPv6(lowerHost)
  }

  try {
    const lookupResults = await dns.lookup(lowerHost, { all: true })
    for (const res of lookupResults) {
      const addr = res.address
      const type = net.isIP(addr)
      if (type === 4 && isPrivateOrLocalIPv4(addr)) {
        return false
      }
      if (type === 6 && isPrivateOrLocalIPv6(addr)) {
        return false
      }
    }
  } catch (err) {
    return false
  }

  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          let parsedUrl: URL
          try {
            parsedUrl = new URL(url)
          } catch (err) {
            throw new Error('Invalid URL format')
          }

          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('Only HTTP and HTTPS protocols are allowed')
          }

          const isSafe = await isSafeHost(parsedUrl.hostname)
          if (!isSafe) {
            throw new Error('Host is not allowed (SSRF protection)')
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
