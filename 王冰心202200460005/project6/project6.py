import hashlib
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


class GooglePasswordCheckup:
    def __init__(self):
        # 初始化椭圆曲线参数 (使用P-256曲线)
        self.curve = ec.SECP256R1()
        self.generator = ec.EllipticCurvePublicKey.from_encoded_point(
            self.curve, b'\x04' +
                        bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296") +
                        bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        ).public_numbers().g

        # 服务器端凭证数据库
        self.server_database = set()

        # 存储客户端状态
        self.client_state = {}

    def _hash_credentials(self, username, password):
        """计算用户名和密码的哈希值"""
        cred_str = f"{username}:{password}".encode('utf-8')
        return hashlib.sha256(cred_str).digest()

    def _point_to_bytes(self, point):
        """将椭圆曲线点转换为字节"""
        return point.x.to_bytes(32, 'big') + point.y.to_bytes(32, 'big')

    def _bytes_to_point(self, data):
        """将字节转换回椭圆曲线点"""
        x = int.from_bytes(data[:32], 'big')
        y = int.from_bytes(data[32:], 'big')
        return ec.EllipticCurvePublicNumbers(x, y, self.curve).public_key(default_backend())

    def client_setup(self, username, password):
        """客户端初始化查询"""
        # 1. 计算凭证哈希 h = H(username, password)
        h = self._hash_credentials(username, password)

        # 2. 生成随机盲化因子 α
        alpha = ec.generate_private_key(self.curve, default_backend())
        alpha_public = alpha.public_key().public_numbers()

        # 3. 计算盲化查询值 Q = H(h) * G * α
        h_int = int.from_bytes(h, 'big')
        h_point = h_int * self.generator

        # Q = α * (H(h) * G)
        Q = alpha * h_point

        # 保存状态用于后续处理
        self.client_state = {
            'alpha': alpha,
            'h': h,
            'Q': Q
        }

        # 返回盲化查询值
        return self._point_to_bytes(Q)

    def server_process(self, query_bytes):
        """服务器处理查询"""
        # 1. 解析客户端查询
        Q = self._bytes_to_point(query_bytes)

        # 2. 为数据库中每个凭证计算响应
        responses = []
        for cred_hash in self.server_database:
            # 计算 H(cred_hash)
            h_int = int.from_bytes(cred_hash, 'big')
            h_point = h_int * self.generator

            # 计算 R_i = Q - H(cred_hash) * G
            R_i = Q - h_point
            responses.append(R_i)

        # 3. 聚合响应值 (论文中的求和操作)
        aggregated_response = responses[0]
        for i in range(1, len(responses)):
            aggregated_response += responses[i]

        return self._point_to_bytes(aggregated_response)

    def client_process(self, response_bytes):
        """客户端处理服务器响应"""
        # 1. 解析服务器响应
        R_aggregated = self._bytes_to_point(response_bytes)

        # 2. 去除盲化: R = α^{-1} * R_aggregated
        alpha_inv = self.client_state['alpha'].private_numbers().private_value
        n = self.curve.key_size
        alpha_inv = pow(alpha_inv, -1, n)  # 模逆

        R = alpha_inv * R_aggregated

        # 3. 检查结果: 如果 R == 0，则凭证泄露
        return R.public_numbers().x == 0 and R.public_numbers().y == 0

    def add_to_database(self, username, password):
        """向服务器数据库添加凭证"""
        h = self._hash_credentials(username, password)
        self.server_database.add(h)


# 示例用法
if __name__ == "__main__":
    # 初始化协议
    gpc = GooglePasswordCheckup()

    # 向服务器数据库添加一些凭证
    gpc.add_to_database("user1", "password123")
    gpc.add_to_database("user2", "securePass!")
    gpc.add_to_database("user3", "qwerty")

    # 测试1: 检查存在的凭证
    print("Testing with leaked credential...")
    query = gpc.client_setup("user1", "password123")
    response = gpc.server_process(query)
    result = gpc.client_process(response)
    print(f"Credential leaked? {result} (Expected: True)")

    # 测试2: 检查不存在的凭证
    print("\nTesting with safe credential...")
    query = gpc.client_setup("user4", "safePassword")
    response = gpc.server_process(query)
    result = gpc.client_process(response)
    print(f"Credential leaked? {result} (Expected: False)")

    # 测试3: 检查错误密码
    print("\nTesting with wrong password...")
    query = gpc.client_setup("user1", "wrongPassword")
    response = gpc.server_process(query)
    result = gpc.client_process(response)
    print(f"Credential leaked? {result} (Expected: False)")