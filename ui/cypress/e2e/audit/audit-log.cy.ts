/// <reference types="cypress" />

describe('Audit Log Page', () => {
  let keyId: string

  const refresh = () => cy.get('button').find('svg.lucide-refresh-cw').parent().click()

  const event = (number: number, actor = 'admin') => ({
    id: `${number}`,
    timestamp: new Date(number * 1000).toISOString(),
    event_type: 'sign',
    actor,
    resource: `key-${number}`,
    action: 'sign',
    result: 'success',
  })

  beforeEach(() => {
    cy.setupAuth()
    cy.visit('/audit')
    cy.createKeyViaApi({ algorithm: 'ED25519' }).then((key) => {
      keyId = key.key_id
      refresh()
      cy.get(`[title="${keyId}"]`).should('exist')
    })
  })

  afterEach(() => {
    cy.deleteKeyViaApi(keyId)
  })

  it('shows the newest event first', () => {
    cy.get('table tbody tr')
      .first()
      .within(() => {
        cy.contains('generate_key').should('exist')
        cy.contains('admin').should('exist')
        cy.get(`[title="${keyId}"]`).should('exist')
        cy.contains('success').should('exist')
      })
  })

  it('filters by type and actor', () => {
    cy.contains('table tbody tr', 'authorize_generate_key').should('exist')
    cy.contains('button', 'Filters').click()
    cy.get('button[role="combobox"]').click()
    cy.contains('[role="option"]', 'key_generation').click()
    cy.contains('table tbody tr', 'authorize_generate_key').should('not.exist')
    cy.get(`[title="${keyId}"]`).should('exist')

    cy.get('#actor-filter').type('nobody')
    cy.contains('No events').should('be.visible')
    cy.get('[role="alert"]').should('not.exist')
    cy.get('#actor-filter').clear().type('admin')
    cy.get(`[title="${keyId}"]`).should('exist')
  })

  it('loads older events while new ones are logged', () => {
    let newest = 100
    cy.intercept('GET', '**/api/hsm/audit*', (req) => {
      const end = req.query.end ? Date.parse(`${req.query.end}`) / 1000 : newest
      const events = Array.from({ length: end }, (_, i) => event(end - i))
      req.reply({ entries: events.slice(0, Number(req.query.limit)), total: end })
      newest += 100
    })
    refresh()
    cy.contains('50 of 100 events').should('be.visible')
    cy.contains('button', 'Load More').click()
    cy.get('table tbody tr').should('have.length', 100)
    cy.get('table tbody tr').first().find('[title="key-100"]').should('exist')
    cy.get('table tbody tr').last().find('[title="key-1"]').should('exist')
  })

  it('exports text that looks like a formula as text', () => {
    cy.intercept('GET', '**/api/hsm/audit*', { entries: [event(1, '=1+1')], total: 1 })
    refresh()
    cy.get('[title="=1+1"]').should('exist')
    cy.window().then((win) => {
      cy.stub(win.HTMLAnchorElement.prototype, 'click')
      cy.spy(win.URL, 'createObjectURL').as('file')
    })
    cy.contains('button', 'Export').click()
    cy.get('@file')
      .its('firstCall.args.0')
      .then((file: Blob) => file.text())
      .should('include', `"'=1+1"`)
  })

  it('says so if the server refuses the log', () => {
    cy.intercept('GET', '**/api/hsm/audit*', {
      statusCode: 403,
      body: { error: 'FORBIDDEN', message: 'Permission denied' },
    })
    refresh()
    cy.get('[role="alert"]').contains('Permission denied').should('be.visible')
    cy.get(`[title="${keyId}"]`).should('exist')
  })
})
