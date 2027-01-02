/// <reference types="cypress" />

describe('Key List Page', () => {
  beforeEach(() => {
    cy.setupAuth()
    cy.visit('/keys')
  })

  describe('Page Display', () => {
    it('displays the keys page header', () => {
      cy.contains('h1, h2', /keys/i).should('be.visible')
    })

    it('displays Create Key button', () => {
      cy.contains('button', /create key/i).should('be.visible')
    })

    it('displays the keys table', () => {
      cy.get('table').should('exist')
    })

    it('displays refresh button with icon', () => {
      cy.get('button').find('svg.lucide-refresh-cw').should('exist')
    })
  })

  describe('Table Headers', () => {
    it('displays expected column headers', () => {
      cy.get('table thead').within(() => {
        cy.contains('Key ID').should('exist')
        cy.contains('Algorithm').should('exist')
        cy.contains('Namespace').should('exist')
        cy.contains('Status').should('exist')
        cy.contains('Created').should('exist')
      })
    })
  })

  describe('Key Display', () => {
    let testKeyId: string

    beforeEach(() => {
      // Intercept the keys API call
      cy.intercept('GET', '**/api/hsm/keys*').as('getKeys')

      // Create a test key
      cy.createKeyViaApi({ algorithm: 'ED25519', purpose: 'SIGN' }).then((key) => {
        testKeyId = key.key_id
        // Visit keys page
        cy.visit('/keys')
        // Wait for keys API to complete
        cy.wait('@getKeys')
        // Click refresh to ensure we have latest data
        cy.get('button').find('svg.lucide-refresh-cw').parent().click()
        cy.wait('@getKeys')
        // Wait for key to appear (UI truncates key IDs, so use first 8 chars)
        cy.contains(testKeyId.substring(0, 8), { timeout: 10000 }).should('exist')
      })
    })

    afterEach(() => {
      if (testKeyId) {
        cy.deleteKeyViaApi(testKeyId)
      }
    })

    it('displays created key in the list', () => {
      cy.contains(testKeyId.substring(0, 8)).should('be.visible')
    })

    it('displays key algorithm', () => {
      cy.contains('Ed25519').should('be.visible')
    })

    it('displays key status badge', () => {
      cy.contains(testKeyId.substring(0, 8))
        .parents('tr')
        .within(() => {
          cy.contains(/Active/i).should('exist')
        })
    })

    it('shows key namespace', () => {
      cy.contains(testKeyId.substring(0, 8))
        .parents('tr')
        .within(() => {
          cy.contains('default').should('exist')
        })
    })
  })

  describe('Search and Filter', () => {
    let testKeyId: string

    beforeEach(() => {
      // Intercept the keys API call
      cy.intercept('GET', '**/api/hsm/keys*').as('getKeys')

      cy.createKeyViaApi({ algorithm: 'ED25519' }).then((key) => {
        testKeyId = key.key_id
        cy.visit('/keys')
        // Wait for keys API to complete
        cy.wait('@getKeys')
        // Click refresh to ensure we have latest data
        cy.get('button').find('svg.lucide-refresh-cw').parent().click()
        cy.wait('@getKeys')
        cy.contains(testKeyId.substring(0, 8), { timeout: 10000 }).should('exist')
      })
    })

    afterEach(() => {
      if (testKeyId) {
        cy.deleteKeyViaApi(testKeyId)
      }
    })

    it('filters keys by search input', () => {
      cy.get('input[placeholder*="Search keys"]')
        .first()
        .type(testKeyId.substring(0, 8))

      cy.contains(testKeyId.substring(0, 8)).should('be.visible')
    })

    it('shows empty state for non-matching search', () => {
      cy.get('input[placeholder*="Search keys"]')
        .first()
        .type('nonexistent-key-xyz')

      // Should show "No keys found" message
      cy.contains('No keys found').should('be.visible')
    })

    it('clears filter and shows keys', () => {
      cy.get('input[placeholder*="Search keys"]')
        .first()
        .type('xyz')

      cy.contains('No keys found').should('be.visible')

      cy.get('input[placeholder*="Search keys"]')
        .first()
        .clear()

      // Key should be visible again
      cy.contains(testKeyId.substring(0, 8)).should('be.visible')
    })
  })

  describe('Many Keys', () => {
    beforeEach(() => {
      cy.mockKeys(1050)
      cy.visit('/keys')
    })

    it('shows the newest keys first, and more of them on request', () => {
      cy.get('table tbody tr').should('have.length', 100)
      cy.get('table tbody tr').first().should('contain', 'key-1050')
      cy.contains('100 of 1050 keys').should('be.visible')

      cy.contains('button', 'Load More').click()

      cy.get('table tbody tr').should('have.length', 200)
      cy.get('table tbody tr').last().should('contain', 'key-0851')
      cy.contains('200 of 1050 keys').should('be.visible')

      // A new search begins with the first rows again.
      cy.get('input[placeholder*="Search keys"]').type('ed25519')

      cy.contains('100 of 1050 keys').should('be.visible')
    })

    it('finds the oldest key', () => {
      cy.get('input[placeholder*="Search keys"]').type(' KEY-0001 ')

      cy.get('table tbody tr').should('have.length', 1).and('contain', 'key-0001')
      cy.contains('1 of 1 keys').should('be.visible')
      cy.contains('button', 'Load More').should('not.exist')
    })

    it('says so if the server does not send all of them', () => {
      cy.intercept('GET', '**/api/hsm/keys*cursor=*', { statusCode: 502 })
      cy.visit('/keys')

      cy.contains("Can't show the keys:").should('be.visible')
      cy.get('table').should('not.exist')
    })
  })

  describe('Filters in the Address', () => {
    beforeEach(() => {
      cy.mockKeys(30)
    })

    it('shows only the active keys', () => {
      cy.visit('/keys?status=active')

      cy.contains('27 of 27 keys').should('be.visible')
      cy.get('table tbody').should('not.contain', 'Inactive')
      cy.get('button[aria-label="Status"]').should('contain', 'Active')
    })

    it('shows the keys of the chosen status, also after a reload', () => {
      cy.visit('/keys')
      cy.contains('30 of 30 keys').should('be.visible')

      cy.get('button[aria-label="Status"]').click()
      cy.get('[role="option"]').contains('Inactive').click()

      cy.contains('3 of 3 keys').should('be.visible')
      cy.reload()
      cy.contains('3 of 3 keys').should('be.visible')
    })

    it('shows all keys if it does not know the status', () => {
      cy.visit('/keys?status=unknown')

      cy.contains('30 of 30 keys').should('be.visible')
      cy.get('button[aria-label="Status"]').should('contain', 'All statuses')
    })

    it('asks the server for the keys of the namespace', () => {
      cy.intercept('GET', '**/api/hsm/keys*namespace=payments*').as('getKeys')
      cy.visit('/keys?namespace=payments')

      cy.wait('@getKeys')
      cy.contains('Keys in the namespace payments').should('be.visible')
    })
  })

  describe('Refresh Functionality', () => {
    it('refreshes the key list when refresh button is clicked', () => {
      cy.intercept('GET', '**/api/hsm/keys*').as('getKeys')

      cy.get('button').find('svg.lucide-refresh-cw').parent().click()

      cy.wait('@getKeys')
    })
  })

  describe('Navigation', () => {
    let testKeyId: string

    beforeEach(() => {
      // Intercept the keys API call
      cy.intercept('GET', '**/api/hsm/keys*').as('getKeys')

      cy.createKeyViaApi().then((key) => {
        testKeyId = key.key_id
        cy.visit('/keys')
        // Wait for keys API to complete
        cy.wait('@getKeys')
        // Click refresh to ensure we have latest data
        cy.get('button').find('svg.lucide-refresh-cw').parent().click()
        cy.wait('@getKeys')
        cy.contains(testKeyId.substring(0, 8), { timeout: 10000 }).should('exist')
      })
    })

    afterEach(() => {
      if (testKeyId) {
        cy.deleteKeyViaApi(testKeyId)
      }
    })

    it('navigates to key detail page via View Details menu', () => {
      // Find the row with our key and click the actions menu
      cy.contains(testKeyId.substring(0, 8))
        .parents('tr')
        .within(() => {
          cy.get('button').find('svg.lucide-more-horizontal').parent().click()
        })

      // Click View Details in the dropdown
      cy.get('[role="menuitem"]').contains('View Details').click()

      cy.url().should('include', `/keys/detail?id=${testKeyId}`)
    })
  })

  describe('Empty State', () => {
    it('displays table structure', () => {
      cy.get('table').should('exist')
    })
  })
})
