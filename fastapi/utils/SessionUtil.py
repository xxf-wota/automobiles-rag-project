import uuid
from common import RedisUtil
import os
from dotenv import load_dotenv
load_dotenv()

SESSTION_EXPIRE = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES")) * 60

def create_session(user_id: str, token: str, role: str, email: str, username: str, status: bool) -> str:
    """创建session，返回session_id"""
    session_id = str(uuid.uuid4()) # 生成随机session_id
    conn = RedisUtil.get_redis_conn()
    session_data = {
        "token": token,
        "user_id": user_id,
        "role": role,
        "email": email,
        "username": username,
        # bool 会触发 redis-py 的 DataError，统一转成 int 存储
        "status": int(status),
    }
    # 注意：目前 Redis 为 3.0.x，HSET 一次只支持一个字段（多字段是 Redis 4.0 才支持），
    # 不能使用 hset(name, mapping=...) 的多字段写法，需逐字段写入
    for field, value in session_data.items():
        conn.hset(session_id, field, value)
    conn.expire(session_id, SESSTION_EXPIRE) # 设置过期时间
    RedisUtil.close_redis_conn(conn)
    return session_id

def get_session(session_id: str) -> dict | None:
    """根据session_id获取用户信息，不存在或过期返回None"""
    conn = RedisUtil.get_redis_conn()
    # session 通过 hset 存储为哈希结构，必须用 hgetall 读取
    # 若用 get 读取哈希键会始终返回 None，导致所有请求都提示“会话已过期”
    data = conn.hgetall(session_id)
    RedisUtil.close_redis_conn(conn)
    return data if data else None

def delete_session(session_id: str) -> None:
    """删除session（退出登录时调用"""
    conn = RedisUtil.get_redis_conn()
    conn.delete(session_id)
    RedisUtil.close_redis_conn(conn)

# 没有 refresh_session：会话的过期时间从登录那一刻算起，30 分钟内有效，不因访问而延长。
# 曾经有过一版做"滑动续期"，但 JWT 的 exp 写在 token 里、Redis 的 TTL 推不动它，
# 两者时长又恰好相同，结果只是每次请求多一次写操作，用户还是第 30 分钟被踢。
# 要做对，得让过期时间只有一个来源；这个项目不需要更长的会话，所以直接不续。
# 详细说明见 utils/RolePermission.py 里 get_current_user 的注释。

