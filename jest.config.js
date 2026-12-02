module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  transform: {
    '^.+\\.tsx?
  },
  transformIgnorePatterns: ['/node_modules/(?!(?:htmlparser2|domhandler|domutils|dom-serializer|domelementtype|entities)(?:/|$))'],
  testRegex: '(/__tests__/.*|(\\.|/)(test|spec))\\.tsx?$',
  moduleFileExtensions: ['ts', 'tsx', 'js', 'jsx', 'json', 'node'],
  collectCoverage: true,
  clearMocks: true,
  coverageDirectory: "coverage",
  coverageReporters: ['text', 'lcov'],
  verbose: true
}; : 'ts-jest',
    '^.+\\.m?js
  },
  testRegex: '(/__tests__/.*|(\\.|/)(test|spec))\\.tsx?$',
  moduleFileExtensions: ['ts', 'tsx', 'js', 'jsx', 'json', 'node'],
  collectCoverage: true,
  clearMocks: true,
  coverageDirectory: "coverage",
  coverageReporters: ['text', 'lcov'],
  verbose: true
}; : '<rootDir>/jest.esm-transformer.cjs'
  },
  testRegex: '(/__tests__/.*|(\\.|/)(test|spec))\\.tsx?$',
  moduleFileExtensions: ['ts', 'tsx', 'js', 'jsx', 'json', 'node'],
  collectCoverage: true,
  clearMocks: true,
  coverageDirectory: "coverage",
  coverageReporters: ['text', 'lcov'],
  verbose: true
}; 