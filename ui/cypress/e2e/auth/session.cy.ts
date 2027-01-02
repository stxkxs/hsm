/// <reference types="cypress" />

describe('Session', () => {
  const ended = 'Your session has ended'
  const expectPage = (title: string) => cy.contains('h1', title).should('be.visible')
  const storedToken = () =>
    cy.window().its('localStorage').invoke('getItem', 'hsm_auth_token')
  const signIn = (username: string, password: string) => {
    cy.get('#username').type(username)
    cy.get('#password').type(password)
    cy.get('button[type="submit"]').click()
  }
  const endOnTheServer = () => {
    storedToken().then((token) => {
      const headers = { Authorization: `Bearer ${token}` }
      cy.request({ method: 'POST', url: `${Cypress.expose('apiUrl')}/auth/logout`, headers })
    })
  }

  beforeEach(() => {
    cy.clearAppState()
    cy.loginViaApi()
  })

  describe('goes on', () => {
    const failures = {
      'if the server cannot be reached': { forceNetworkError: true },
      'if a proxy answers with an error': { statusCode: 502 },
    }
    Object.entries(failures).forEach(([name, failure]) => {
      it(name, () => {
        cy.intercept('GET', '**/api/hsm/auth/me', failure).as('me')
        cy.visit('/keys')
        cy.wait('@me')
        expectPage('Keys')
        storedToken().should('exist')
      })
    })

    const pages = {
      '/keys': 'the keys',
      '/keys/detail?id=key-1': 'the key',
      '/audit': 'the audit log',
      '/webhooks': 'the webhooks',
      '/namespaces': 'the namespaces',
    }
    Object.entries(pages).forEach(([path, content]) => {
      it(`if the server does not send ${content}, and the page says so`, () => {
        cy.intercept('GET', '**/api/hsm/**', { statusCode: 502 })
        cy.visit(path)
        cy.contains(`Can't show ${content}:`).should('be.visible')
      })
    })

    it('if the server does not send the keys to choose from, and the list says so', () => {
      cy.intercept('GET', '**/api/hsm/**', { statusCode: 502 })
      cy.visit('/operations/sign')
      cy.get('button[role="combobox"]').first().click()
      cy.contains("Can't show the keys:").should('be.visible')
    })

    it('if the page is reloaded before it has loaded', () => {
      cy.intercept('GET', '**/api/hsm/auth/me', (req) => {
        req.continue((res) => {
          res.setDelay(1000)
        })
      })
      cy.visit('/keys')
      cy.reload()
      expectPage('Keys')
    })

    it('if someone enters a wrong password on the login page', () => {
      cy.visit('/login')
      signIn('operator', 'wrong')
      cy.contains('Authentication failed').should('be.visible')
      cy.contains(ended).should('not.exist')
      storedToken().should('exist')
    })

    it('if the server refuses a request of the session before', () => {
      cy.intercept('GET', '**/api/hsm/audit*', (req) => {
        window.localStorage.setItem('hsm_auth_token', 'the:next')
        req.reply({ statusCode: 401, body: { message: 'Authentication failed' } })
      })
      cy.visit('/audit')
      cy.get('[role="alert"]').contains('Authentication failed').should('be.visible')
      expectPage('Audit Log')
      storedToken().should('eq', 'the:next')
    })
  })

  describe('ends', () => {
    it('if the server no longer accepts it, and the login page says so', () => {
      cy.visit('/audit')
      cy.contains('table tbody tr', 'admin').should('exist')
      endOnTheServer()
      cy.get('button').find('svg.lucide-refresh-cw').parent().click()
      cy.url().should('include', '/login')
      cy.contains(ended).should('be.visible')
      storedToken().should('be.null')

      signIn('admin', 'dev')
      expectPage('Dashboard')
      cy.contains(ended).should('not.exist')
    })

    it('if the user signs out in another tab', () => {
      cy.visit('/audit')
      cy.contains('table tbody tr', 'admin').should('exist')
      cy.logout()
      cy.get('button').find('svg.lucide-refresh-cw').parent().click()
      cy.url().should('include', '/login')
    })

    const signOuts = {
      'if the user signs out': () => {},
      'if the user signs out after it has ended on the server': endOnTheServer,
    }
    Object.entries(signOuts).forEach(([name, before]) => {
      it(`without that message ${name}`, () => {
        cy.visit('/settings')
        cy.contains('h1', 'Settings').should('be.visible')
        before()
        cy.get('button.rounded-full').first().click()
        cy.get('[role="menuitem"]').contains('Logout').click()
        cy.url().should('include', '/login')
        cy.get('button[type="submit"]').should('be.enabled')
        cy.contains(ended).should('not.exist')
      })
    })
  })
})
