import numpy as np
import cv2
import matplotlib.pyplot as plt
from skimage.util import random_noise
from skimage.transform import rotate, resize, AffineTransform, warp
from pywt import dwt2, idwt2


class DigitalWatermark:
    def __init__(self, watermark_strength=0.05):
        """
        初始化数字水印系统
        :param watermark_strength: 水印嵌入强度 (0-1)
        """
        self.watermark_strength = watermark_strength
        self.original_watermark = None
        self.watermark_size = None

    def generate_watermark(self, size=(64, 64)):
        """
        生成二值水印图像
        :param size: 水印尺寸
        :return: 二值水印图像
        """
        # 创建一个简单的水印图案（文字+图案）
        watermark = np.zeros(size, dtype=np.uint8)

        # 添加文字水印
        cv2.putText(watermark, 'COPY', (5, 20),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, 255, 1)
        cv2.putText(watermark, 'RIGHT', (5, 40),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, 255, 1)

        # 添加图案
        cv2.circle(watermark, (size[0] // 2, size[1] // 2), 20, 255, -1)
        cv2.rectangle(watermark, (10, 50), (size[0] - 10, size[1] - 10), 255, 2)

        self.original_watermark = watermark
        self.watermark_size = size
        return watermark

    def embed_watermark(self, host_image, watermark=None):
        """
        在宿主图像中嵌入水印
        :param host_image: 宿主图像 (BGR格式)
        :param watermark: 水印图像 (二值图像)
        :return: 含水印的图像
        """
        if watermark is None:
            watermark = self.generate_watermark()
        else:
            self.original_watermark = watermark
            self.watermark_size = watermark.shape[:2]

        # 转换为YCrCb颜色空间，在Y通道嵌入水印
        ycrcb = cv2.cvtColor(host_image, cv2.COLOR_BGR2YCrCb)
        Y, Cr, Cb = cv2.split(ycrcb)

        # 对Y通道进行二级小波变换
        coeffs_Y = dwt2(Y.astype(np.float32), 'haar')
        cA, (cH, cV, cD) = coeffs_Y

        # 对水印进行奇异值分解
        U_w, S_w, V_w = np.linalg.svd(watermark.astype(np.float32), full_matrices=False)

        # 对LL子带进行奇异值分解并嵌入水印
        U, S, V = np.linalg.svd(cA, full_matrices=False)
        S_watermarked = S + self.watermark_strength * S_w[:len(S)]

        # 重构LL子带
        cA_watermarked = U @ np.diag(S_watermarked) @ V

        # 重构小波系数
        coeffs_watermarked = (cA_watermarked, (cH, cV, cD))

        # 逆小波变换
        Y_watermarked = idwt2(coeffs_watermarked, 'haar')
        Y_watermarked = np.clip(Y_watermarked, 0, 255).astype(np.uint8)

        # 合并通道并转换回BGR
        ycrcb_watermarked = cv2.merge([Y_watermarked, Cr, Cb])
        watermarked_image = cv2.cvtColor(ycrcb_watermarked, cv2.COLOR_YCrCb2BGR)

        return watermarked_image

    def extract_watermark(self, watermarked_image, original_host=None):
        """
        从含水印图像中提取水印
        :param watermarked_image: 含水印的图像
        :param original_host: 原始宿主图像 (可选，用于非盲提取)
        :return: 提取的水印图像
        """
        # 转换为YCrCb颜色空间
        ycrcb_watermarked = cv2.cvtColor(watermarked_image, cv2.COLOR_BGR2YCrCb)
        Y_w, Cr_w, Cb_w = cv2.split(ycrcb_watermarked)

        # 对含水印图像的Y通道进行小波变换
        coeffs_w = dwt2(Y_w.astype(np.float32), 'haar')
        cA_w, _ = coeffs_w

        # 对含水印的LL子带进行SVD
        U_w, S_w, V_w = np.linalg.svd(cA_w, full_matrices=False)

        if original_host is not None:
            # 非盲提取 - 使用原始宿主图像
            ycrcb_original = cv2.cvtColor(original_host, cv2.COLOR_BGR2YCrCb)
            Y_o, _, _ = cv2.split(ycrcb_original)
            coeffs_o = dwt2(Y_o.astype(np.float32), 'haar')
            cA_o, _ = coeffs_o
            U_o, S_o, V_o = np.linalg.svd(cA_o, full_matrices=False)

            # 计算提取的奇异值
            S_extracted = (S_w - S_o) / self.watermark_strength
        else:
            # 盲提取 - 假设奇异值变化主要由水印引起
            S_extracted = (S_w - S_w.mean()) / self.watermark_strength

        # 重构水印
        watermark_size = self.watermark_size or (64, 64)
        S_extracted = S_extracted[:min(len(S_extracted), watermark_size[0])]
        extracted_watermark = U_w[:, :len(S_extracted)] @ np.diag(S_extracted) @ V_w[:len(S_extracted), :]

        # 二值化处理
        extracted_watermark = np.clip(extracted_watermark, 0, 255)
        _, extracted_watermark = cv2.threshold(extracted_watermark.astype(np.uint8),
                                               127, 255, cv2.THRESH_BINARY)

        # 调整尺寸
        if extracted_watermark.shape != watermark_size:
            extracted_watermark = cv2.resize(extracted_watermark, watermark_size)

        return extracted_watermark

    def calculate_similarity(self, watermark1, watermark2):
        """
        计算两个水印之间的相似度 (Normalized Correlation)
        :param watermark1: 水印图像1
        :param watermark2: 水印图像2
        :return: 相似度 (0-1)
        """
        if watermark1.shape != watermark2.shape:
            watermark2 = cv2.resize(watermark2, watermark1.shape[::-1])

        # 转换为二值图像
        _, w1 = cv2.threshold(watermark1, 127, 1, cv2.THRESH_BINARY)
        _, w2 = cv2.threshold(watermark2, 127, 1, cv2.THRESH_BINARY)

        # 计算归一化互相关系数
        numerator = np.sum(w1 * w2)
        denominator = np.sqrt(np.sum(w1 ** 2) * np.sum(w2 ** 2))

        if denominator == 0:
            return 0.0

        return numerator / denominator

    def apply_attacks(self, image):
        """
        应用各种攻击以测试水印鲁棒性
        :param image: 输入图像
        :return: 攻击后的图像列表和攻击名称列表
        """
        attacked_images = []
        attack_names = []

        # 1. 无攻击 (原始图像)
        attacked_images.append(image.copy())
        attack_names.append("原始图像")

        # 2. 高斯噪声
        noisy = random_noise(image, mode='gaussian', var=0.01) * 255
        attacked_images.append(noisy.astype(np.uint8))
        attack_names.append("高斯噪声")

        # 3. JPEG压缩 (模拟)
        jpeg_quality = 30
        encode_param = [int(cv2.IMWRITE_JPEG_QUALITY), jpeg_quality]
        _, jpeg_encoded = cv2.imencode('.jpg', image, encode_param)
        jpeg_compressed = cv2.imdecode(jpeg_encoded, 1)
        attacked_images.append(jpeg_compressed)
        attack_names.append("JPEG压缩")

        # 4. 旋转攻击 (15度)
        rotated = rotate(image, angle=15, mode='reflect') * 255
        attacked_images.append(rotated.astype(np.uint8))
        attack_names.append("旋转攻击")

        # 5. 缩放攻击 (缩小再放大)
        scaled_down = resize(image, (image.shape[0] // 2, image.shape[1] // 2),
                             anti_aliasing=True) * 255
        scaled_up = resize(scaled_down, image.shape, anti_aliasing=True) * 255
        attacked_images.append(scaled_up.astype(np.uint8))
        attack_names.append("缩放攻击")

        # 6. 裁剪攻击 (中央裁剪25%)
        h, w = image.shape[:2]
        cropped = image[h // 4:3 * h // 4, w // 4:3 * w // 4]
        cropped_resized = cv2.resize(cropped, (w, h))
        attacked_images.append(cropped_resized)
        attack_names.append("裁剪攻击")

        # 7. 对比度调整
        contrast = cv2.convertScaleAbs(image, alpha=1.5, beta=0)
        attacked_images.append(contrast)
        attack_names.append("对比度增强")

        # 8. 亮度调整
        brightness = cv2.convertScaleAbs(image, alpha=1.0, beta=50)
        attacked_images.append(brightness)
        attack_names.append("亮度增加")

        # 9. 模糊攻击
        blurred = cv2.GaussianBlur(image, (15, 15), 0)
        attacked_images.append(blurred)
        attack_names.append("高斯模糊")

        # 10. 锐化攻击
        kernel = np.array([[-1, -1, -1], [-1, 9, -1], [-1, -1, -1]])
        sharpened = cv2.filter2D(image, -1, kernel)
        attacked_images.append(sharpened)
        attack_names.append("锐化攻击")

        return attacked_images, attack_names

    def test_robustness(self, host_image, watermark=None, show_results=True):
        """
        测试水印系统的鲁棒性
        :param host_image: 宿主图像
        :param watermark: 水印图像 (可选)
        :param show_results: 是否显示结果
        :return: 相似度结果
        """
        # 嵌入水印
        watermarked_image = self.embed_watermark(host_image, watermark)

        # 应用各种攻击
        attacked_images, attack_names = self.apply_attacks(watermarked_image)

        # 提取水印并计算相似度
        similarities = []
        extracted_watermarks = []

        for attacked_img in attacked_images:
            extracted_wm = self.extract_watermark(attacked_img)
            extracted_watermarks.append(extracted_wm)

            similarity = self.calculate_similarity(self.original_watermark, extracted_wm)
            similarities.append(similarity)

        # 显示结果
        if show_results:
            plt.figure(figsize=(18, 12))

            # 显示原始图像和水印
            plt.subplot(4, 4, 1)
            plt.imshow(cv2.cvtColor(host_image, cv2.COLOR_BGR2RGB))
            plt.title("原始宿主图像")
            plt.axis('off')

            plt.subplot(4, 4, 2)
            plt.imshow(watermarked_image if watermarked_image.ndim == 3 else
                       cv2.cvtColor(watermarked_image, cv2.COLOR_BGR2RGB))
            plt.title("含水印图像")
            plt.axis('off')

            plt.subplot(4, 4, 3)
            plt.imshow(self.original_watermark, cmap='gray')
            plt.title("原始水印")
            plt.axis('off')

            # 显示攻击后的图像和提取的水印
            for i in range(min(12, len(attacked_images))):
                plt.subplot(4, 4, i + 4)

                if attacked_images[i].ndim == 3:
                    display_img = cv2.cvtColor(attacked_images[i], cv2.COLOR_BGR2RGB)
                else:
                    display_img = attacked_images[i]

                plt.imshow(display_img)
                plt.title(f"{attack_names[i]}\n相似度: {similarities[i]:.3f}")
                plt.axis('off')

            plt.tight_layout()
            plt.show()

        return similarities, attack_names, extracted_watermarks


# 主程序
if __name__ == "__main__":
    # 初始化水印系统
    watermark_system = DigitalWatermark(watermark_strength=0.08)

    # 加载宿主图像
    host_image = cv2.imread('lena.jpg')  # 替换为您的图像路径
    if host_image is None:
        # 使用默认图像
        host_image = cv2.imread(cv2.samples.findFile('lena.jpg'))
        if host_image is None:
            print("无法加载图像，请提供有效的图像路径")
            exit()

    # 测试鲁棒性
    similarities, attack_names, _ = watermark_system.test_robustness(host_image)

    # 打印相似度结果
    print("\n水印鲁棒性测试结果:")
    print("-" * 50)
    for name, sim in zip(attack_names, similarities):
        print(f"{name:15s}: {sim:.4f}")
    print("-" * 50)
    print(f"平均相似度: {np.mean(similarities):.4f}")