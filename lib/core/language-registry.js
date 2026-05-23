const path = require('path');

// Flag indicating if native tree-sitter packages loaded successfully
let hasTreeSitter = false;
let Parser = null;

try {
  Parser = require('tree-sitter');
  hasTreeSitter = true;
} catch (e) {
  // Graceful fallback if native binary compile failed
  hasTreeSitter = false;
}

class LanguageRegistry {
  constructor() {
    this.parsers = new Map();
    this.fallbackParsers = new Map();
    this.setupDefaultParsers();
  }

  setupDefaultParsers() {
    // 1. JavaScript Parser Setup
    try {
      if (hasTreeSitter) {
        const JavaScript = require('tree-sitter-javascript');
        const jsParser = new Parser();
        jsParser.setLanguage(JavaScript);
        
        this.parsers.set('.js', {
          name: 'tree-sitter-javascript',
          parse: (code) => jsParser.parse(code),
          scan: require('../parsers/javascript-parser').scanFile
        });
      }
    } catch (e) {
      // Fall back to Acorn
    }

    // Default Fallback for JS (Acorn based)
    this.fallbackParsers.set('.js', {
      name: 'acorn-javascript',
      scan: require('../parsers/javascript-parser').scanFileWithAcorn
    });
    // Support alternate extensions
    this.fallbackParsers.set('.jsx', this.fallbackParsers.get('.js'));
    this.fallbackParsers.set('.ts', this.fallbackParsers.get('.js'));
    this.fallbackParsers.set('.tsx', this.fallbackParsers.get('.js'));

    // 2. Python Parser Setup
    try {
      if (hasTreeSitter) {
        const Python = require('tree-sitter-python');
        const pyParser = new Parser();
        pyParser.setLanguage(Python);

        this.parsers.set('.py', {
          name: 'tree-sitter-python',
          parse: (code) => pyParser.parse(code),
          scan: require('../parsers/python-parser').scanFile
        });
      }
    } catch (e) {}

    // Fallback for Python (Regex AST based)
    this.fallbackParsers.set('.py', {
      name: 'regex-python',
      scan: require('../parsers/python-parser').scanFileFallback
    });

    // 3. Go Parser Setup
    try {
      if (hasTreeSitter) {
        const Go = require('tree-sitter-go');
        const goParser = new Parser();
        goParser.setLanguage(Go);

        this.parsers.set('.go', {
          name: 'tree-sitter-go',
          parse: (code) => goParser.parse(code),
          scan: require('../parsers/go-parser').scanFile
        });
      }
    } catch (e) {}

    // Fallback for Go (Regex AST based)
    this.fallbackParsers.set('.go', {
      name: 'regex-go',
      scan: require('../parsers/go-parser').scanFileFallback
    });
  }

  /**
   * Resolves the appropriate parser based on the file extension
   */
  getParser(filePath) {
    const ext = path.extname(filePath).toLowerCase();
    
    // Attempt to return Tree-sitter if available
    if (this.parsers.has(ext)) {
      return this.parsers.get(ext);
    }
    
    // Return fallback parser (Acorn/Regex AST maps)
    if (this.fallbackParsers.has(ext)) {
      return this.fallbackParsers.get(ext);
    }

    return null; // File extension not supported
  }

  hasSupport(filePath) {
    const ext = path.extname(filePath).toLowerCase();
    return this.parsers.has(ext) || this.fallbackParsers.has(ext);
  }
}

// Single instance registry export
module.exports = new LanguageRegistry();
