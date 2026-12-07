# Spring-Security-Demo

较完整的 Spring Security 自定义认证授权示例。

## 功能

SysUser/SysPermission 用户权限模型；SysRequestPath 与权限关联；数据库 UserDetailsService；WebSecurityConfig 安全链；验证码过滤器与 Provider；自定义认证成功/失败、未登录、拒绝访问、登出和 Session 过期处理；MyBatis Mapper；登录、注册、验证码等页面和控制器。

## 运行

    mvn clean package
    mvn spring-boot:run

先配置 application.yml 中的数据库和 Redis。该工程用于学习，生产使用前需重新审计密码、验证码、Session 和异常策略。