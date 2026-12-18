/**
 * Custom error class for domain-specific steganography and cryptography failures.
 */
class StegError extends Error {
  /**
   * @param {string} code - Machine-readable error code.
   * @param {string} message - Human-readable error description.
   * @param {number} [status=400] - HTTP status code.
   */
  constructor(code, message, status = 400) {
    super(message);
    this.name = 'StegError';
    this.code = code;
    this.status = status;
  }
}

module.exports = { StegError };
