import { Request, Response } from 'express';
import { ResponseUtil } from '@/utils';
import User from '@/models/User.model';
import { generateTokens } from '@/config';

export class AuthController {
  static async signup(req: Request, res: Response) {
    try {
      const { firstName, lastName, email, phone, password } = req.body;
      const userAlreadyExists = await User.findOne({
        $or: [{ email }, { phone }],
      });

      if (userAlreadyExists) {
        // Check if user exists but needs verification
        if (userAlreadyExists.status === 'NEED_EMAIL_VERIFICATION') {
          // Generate new OTP for existing unverified user
          userAlreadyExists.generateOTP();
          await userAlreadyExists.save();
          return ResponseUtil.success(
            res,
            { email: userAlreadyExists.email },
            'Account already exists but not verified. New OTP sent to email.'
          );
        }

        // Check if user is blocked
        if (userAlreadyExists.status === 'BLOCKED') {
          return ResponseUtil.error(
            res,
            'Your account has been blocked. Please contact support.',
            403
          );
        }

        return ResponseUtil.error(res, 'User already exists', 400);
      }

      const user = new User({
        firstName,
        lastName,
        email,
        phone,
        password,
        signupMethod: 'EMAIL',
        status: 'NEED_EMAIL_VERIFICATION',
      });

      user.generateOTP();
      await user.save();
      // send otp to email
      // const isEmailSent = await emailManager.sendEmailVerification(
      //   email,
      //   `${firstName} ${lastName}`,
      //   otp.code
      // );
      // if (!isEmailSent) {
      //   logger.error('Unable to send the verification email', {
      //     email,
      //   });
      //   return ResponseUtil.error(res, 'Email verification failed', 400);
      // }
      return ResponseUtil.success(res, { email }, 'OTP sent to email');
    } catch (error) {
      return ResponseUtil.error(res, 'Signup failed');
    }
  }

  static async verifyEmail(req: Request, res: Response) {
    try {
      const { email, otp } = req.body;

      // First find the user without status filter to provide better error messages
      const existingUser = await User.findOne({ email });

      if (!existingUser) {
        return ResponseUtil.error(res, 'User not found', 404);
      }

      // Check user status
      if (existingUser.status === 'BLOCKED') {
        return ResponseUtil.error(
          res,
          'Your account has been blocked. Please contact support.',
          403
        );
      }

      if (existingUser.status === 'ACTIVE') {
        return ResponseUtil.error(res, 'Email already verified', 400);
      }

      if (existingUser.status !== 'NEED_EMAIL_VERIFICATION') {
        return ResponseUtil.error(
          res,
          'This account cannot be verified using this method',
          400
        );
      }

      // Validate OTP
      const isOTPValid = existingUser.isOTPValid(otp);
      if (!isOTPValid) {
        return ResponseUtil.error(res, 'Invalid or expired OTP', 400);
      }

      // Update user status
      existingUser.status = 'ACTIVE';
      await existingUser.save();

      // send welcome email
      // const isEmailSent = await emailManager.sendWelcomeEmail(
      //   email,
      //   `${existingUser.firstName} ${existingUser.lastName}`
      // );
      // if (!isEmailSent) {
      //   return ResponseUtil.error(res, 'Welcome email failed', 400);
      // }

      const { accessToken, refreshToken } = generateTokens({
        userId: existingUser._id.toString(),
        role: existingUser.role,
      });

      return ResponseUtil.success(
        res,
        { user: existingUser, accessToken, refreshToken },
        'Email verification successful! Welcome to Glyde'
      );
    } catch (error) {
      return ResponseUtil.error(res, 'Email verification failed');
    }
  }

  static async resendVerificationEmail(req: Request, res: Response) {
    try {
      const { email } = req.body;

      const user = await User.findOne({ email });

      if (!user) {
        return ResponseUtil.error(res, 'User not found', 404);
      }

      // Check if user is blocked
      if (user.status === 'BLOCKED') {
        return ResponseUtil.error(
          res,
          'Your account has been blocked. Please contact support.',
          403
        );
      }

      // Only allow OTP resend for unverified users
      if (
        user.status !== 'NEED_EMAIL_VERIFICATION' &&
        user.status !== 'NEED_PHONE_VERIFICATION'
      ) {
        return ResponseUtil.error(res, 'Account is already verified', 400);
      }

      // Generate and save new OTP
      user.generateOTP();
      await user.save();

      // Return success response
      return ResponseUtil.success(
        res,
        { email: user.email },
        'New OTP has been sent'
      );
    } catch (error) {
      return ResponseUtil.error(res, 'Failed to resend OTP');
    }
  }

  static async login(req: Request, res: Response) {
    try {
      const { email, password } = req.body;
      const user = await User.findOne({ email });

      if (!user) {
        return ResponseUtil.error(res, 'User not found', 400, [
          {
            field: 'email',
            message: 'User not found',
          },
        ]);
      }

      // Check if user is blocked
      if (user.status === 'BLOCKED') {
        return ResponseUtil.error(
          res,
          'Your account has been blocked. Please contact support.',
          403,
          [
            {
              field: 'email',
              message: 'Account blocked',
            },
          ]
        );
      }

      // Check if password reset is needed
      if (user.status === 'NEED_PASSWORD_RESET') {
        return ResponseUtil.error(res, 'Password reset required', 400, [
          {
            field: 'password',
            message: 'You need to reset your password before logging in',
          },
        ]);
      }

      // Validate password
      const isPasswordValid = await user.comparePassword(password);
      if (!isPasswordValid) {
        return ResponseUtil.error(res, 'Invalid password', 400, [
          {
            field: 'password',
            message: 'Invalid email or password',
          },
        ]);
      }

      // Check if email verification is needed
      if (user.status === 'NEED_EMAIL_VERIFICATION') {
        // Generate new OTP for verification
        user.generateOTP();
        await user.save();

        return ResponseUtil.error(res, 'Email not verified', 400, [
          {
            field: 'email',
            message:
              'Email not verified. A new verification code has been sent to your email.',
          },
        ]);
      }

      // Check if phone verification is needed
      if (user.status === 'NEED_PHONE_VERIFICATION') {
        // Generate new OTP for verification
        user.generateOTP();
        await user.save();

        return ResponseUtil.error(res, 'Phone not verified', 400, [
          {
            field: 'phone',
            message:
              'Phone number not verified. A new verification code has been sent to your phone.',
          },
        ]);
      }

      // Generate tokens for authenticated user
      const { accessToken, refreshToken } = generateTokens({
        userId: user._id.toString(),
        role: user.role,
      });

      return ResponseUtil.success(
        res,
        { user, accessToken, refreshToken },
        'Login successful'
      );
    } catch (error) {
      return ResponseUtil.error(res, 'Login failed');
    }
  }
}
