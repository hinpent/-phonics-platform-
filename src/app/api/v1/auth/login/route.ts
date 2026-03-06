import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

export async function POST(request: NextRequest) {
  try {
    console.log('=== Login API Called ===');
    
    const body = await request.json();
    console.log('Request body:', body);

    const { username, password } = body;

    if (!username || !password) {
      return NextResponse.json({
        success: false,
        error: { code: 'VALIDATION_ERROR', message: '缺少必要字段' },
        timestamp: new Date().toISOString(),
      }, { status: 400 });
    }

    // 从数据库查询用户
    const user = await prisma.user.findUnique({
      where: { username },
      include: {
        studentProfile: true,
        teacherProfile: true,
        parentProfile: true,
      },
    });

    if (!user) {
      return NextResponse.json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: '用户名或密码错误' },
        timestamp: new Date().toISOString(),
      }, { status: 401 });
    }

    // 验证密码
    const isPasswordValid = await bcrypt.compare(password, user.passwordHash);

    if (!isPasswordValid) {
      return NextResponse.json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: '用户名或密码错误' },
        timestamp: new Date().toISOString(),
      }, { status: 401 });
    }

    // 检查用户状态
    if (user.status !== 'ACTIVE') {
      return NextResponse.json({
        success: false,
        error: { code: 'ACCOUNT_DISABLED', message: '账户已被禁用' },
        timestamp: new Date().toISOString(),
      }, { status: 403 });
    }

    console.log('Login successful for:', { username, role: user.role });

    // 生成 JWT token
    const token = jwt.sign(
      { userId: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET || 'default-secret',
      { expiresIn: '24h' }
    );

    // 生成 refresh token
    const refreshToken = jwt.sign(
      { userId: user.id, type: 'refresh' },
      process.env.JWT_SECRET || 'default-secret',
      { expiresIn: '7d' }
    );

    return NextResponse.json({
      success: true,
      data: {
        token,
        refreshToken,
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
          role: user.role,
          status: user.status,
        },
        expiresIn: 86400,
      },
      message: '登录成功',
      timestamp: new Date().toISOString(),
    }, { status: 200 });

  } catch (error) {
    console.error('Login error:', error);
    return NextResponse.json({
      success: false,
      error: { code: 'INTERNAL_ERROR', message: '服务器错误' },
      timestamp: new Date().toISOString(),
    }, { status: 500 });
  }
}