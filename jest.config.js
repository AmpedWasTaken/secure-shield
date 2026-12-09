module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  transform: {
    '^.+\\.tsx?$': 'ts-jest',
    '^.+\\.m?js$': '<rootDir>/jest.esm-transformer.cjs'
  },
  transformIgnorePatterns: ['/node_modules/(?!(?:htmlparser2|domhandler|domutils|dom-serializer|domelementtype|entities|@exodus/bytes|parse5|bcp-47|bcp-47-match|is-alphanumerical|is-alphabetical|is-decimal)(?:/|$))'],
  testRegex: '(/__tests__/.*|(\\.|/)(test|spec))\\.tsx?$',
  moduleFileExtensions: ['ts', 'tsx', 'js', 'jsx', 'json', 'node'],
  collectCoverage: true,
  clearMocks: true,
  coverageDirectory: 'coverage',
  coverageReporters: ['text', 'lcov'],
  verbose: true
};
