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
      // const otp = user.generateOTP();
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
      const user = await User.findOne({
        email,
        status: 'NEED_EMAIL_VERIFICATION',
      });
      if (!user) {
        return ResponseUtil.error(res, 'User not found', 400);
      }
      const isOTPValid = user.isOTPValid(otp);
      if (!isOTPValid) {
        return ResponseUtil.error(res, 'Invalid OTP', 400);
      }
      user.status = 'ACTIVE';
      await user.save();
      // send welcome email
      // const isEmailSent = await emailManager.sendWelcomeEmail(
      //   email,
      //   `${user.firstName} ${user.lastName}`
      // );
      // if (!isEmailSent) {
      //   return ResponseUtil.error(res, 'Welcome email failed', 400);
      // }
      const { accessToken, refreshToken } = generateTokens({
        userId: user._id.toString(),
        role: user.role,
      });
      return ResponseUtil.success(
        res,
        { user, accessToken, refreshToken },
        'Email verification successful! Welcome to Glyde'
      );
    } catch (error) {
      return ResponseUtil.error(res, 'Email verification failed');
    }
  }

  static async login(req: Request, res: Response) {
    try {
      const { email, password } = req.body;
      const user = await User.findOne({
        email,
      });
      if (!user) {
        return ResponseUtil.error(res, 'User not found', 400, [
          {
            field: 'email',
            message: 'User not found',
          },
        ]);
      }
      const isPasswordValid = await user.comparePassword(password);
      if (!isPasswordValid) {
        return ResponseUtil.error(res, 'Invalid password', 400, [
          {
            field: 'email',
            message: 'Invalid email or password',
          },
        ]);
      }
      if (user.status === 'NEED_EMAIL_VERIFICATION') {
        return ResponseUtil.error(res, 'Email not verified', 400, [
          {
            field: 'email',
            message: 'Email not verified',
          },
        ]);
      }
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
