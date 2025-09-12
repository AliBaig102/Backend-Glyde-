import { Router } from 'express';
import { AuthController } from '@/controllers/index';
import { validate } from '@/middleware/validation';
import {
  loginValidation,
  resendVerificationEmailValidation,
  signupValidation,
  verifyEmailValidation,
} from '@/validations/auth.validation';

const router = Router();

/**
 * @route   POST /api/v1/auth/user-signup
 * @desc    Sign up a new user
 * @access  Public
 * @body    firstName, lastName, email, password
 */

router.post('/user-signup', validate(signupValidation), AuthController.signup);
/**
 * @route   POST /api/v1/auth/user-login
 * @desc    Login a user
 * @access  Public
 * @body    email, password
 */
router.post('/user-login', validate(loginValidation), AuthController.login);

/**
 * @route   POST /api/v1/auth/user-verify-email
 * @desc    Verify user email
 * @access  Public
 * @body    email, otp
 */
router.post(
  '/user-verify-email',
  validate(verifyEmailValidation),
  AuthController.verifyEmail
);

/**
 * @route   POST /api/v1/auth/resend-verification-email
 * @desc    Resend OTP
 * @access  Public
 * @body    email
 */
router.post(
  '/resend-verification-email',
  validate(resendVerificationEmailValidation),
  AuthController.resendVerificationEmail
);

export default router;
