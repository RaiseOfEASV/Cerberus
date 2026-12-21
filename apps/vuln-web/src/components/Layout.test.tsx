import { screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { mockApi, renderAt, users } from '../test-utils'
import Layout from './Layout'

afterEach(() => vi.unstubAllGlobals())

describe('Layout', () => {
  // Pentest finding 4: a user can end every session of their account.
  it('offers signing out on all devices as a real form POST', async () => {
    mockApi({ 'GET /api/me': users.developer })
    renderAt(<Layout><p>page</p></Layout>, '/app')
    const button = await screen.findByRole('button', { name: 'Sign out on all devices' })
    const form = button.closest('form')
    expect(form).toHaveAttribute('method', 'post')
    expect(form).toHaveAttribute('action', '/auth/logout-all')
  })
})
