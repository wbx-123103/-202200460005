#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sm3.h>

#define LEAF_COUNT 100000  // 10万叶子节点
#define MAX_LEVELS 20      // 最大树深度

// Merkle树节点
typedef struct MerkleNode {
    uint8_t hash[SM3_DIGEST_SIZE];
    struct MerkleNode* left;
    struct MerkleNode* right;
} MerkleNode;

// 创建叶子节点
MerkleNode* create_leaf(const uint8_t* data, size_t len) {
    MerkleNode* node = malloc(sizeof(MerkleNode));
    SM3(data, len, node->hash);
    node->left = NULL;
    node->right = NULL;
    return node;
}

// 计算内部节点哈希 (RFC6962: H(0x01 || left || right))
void compute_inner_hash(MerkleNode* node) {
    uint8_t buffer[1 + SM3_DIGEST_SIZE * 2];
    buffer[0] = 0x01; // 内部节点前缀

    memcpy(buffer + 1, node->left->hash, SM3_DIGEST_SIZE);
    memcpy(buffer + 1 + SM3_DIGEST_SIZE, node->right->hash, SM3_DIGEST_SIZE);

    SM3(buffer, sizeof(buffer), node->hash);
}

// 构建Merkle树
MerkleNode* build_merkle_tree(MerkleNode** leaves, size_t count) {
    if (count == 0) return NULL;
    if (count == 1) return leaves[0];

    // 如果节点数为奇数，复制最后一个节点
    size_t new_count = count;
    if (count % 2 != 0) {
        new_count = count + 1;
        leaves = realloc(leaves, new_count * sizeof(MerkleNode*));
        leaves[new_count - 1] = leaves[count - 1];
    }

    // 创建父节点层
    size_t parent_count = new_count / 2;
    MerkleNode** parents = malloc(parent_count * sizeof(MerkleNode*));

    for (size_t i = 0; i < parent_count; i++) {
        parents[i] = malloc(sizeof(MerkleNode));
        parents[i]->left = leaves[2 * i];
        parents[i]->right = leaves[2 * i + 1];
        compute_inner_hash(parents[i]);
    }

    // 递归构建上层
    MerkleNode* root = build_merkle_tree(parents, parent_count);

    // 释放中间数组
    free(parents);
    return root;
}

// 存在性证明
typedef struct {
    uint8_t hash[SM3_DIGEST_SIZE];
    int is_left; // 0: right, 1: left
} ProofNode;

typedef struct {
    ProofNode* nodes;
    size_t count;
} MerkleProof;

// 生成存在性证明
MerkleProof generate_existence_proof(MerkleNode* root, size_t index, size_t total_leaves) {
    MerkleProof proof = { NULL, 0 };
    size_t level_size = total_leaves;
    size_t max_proof_size = MAX_LEVELS;
    proof.nodes = malloc(max_proof_size * sizeof(ProofNode));

    // 从叶子节点到根节点的路径
    size_t current_index = index;
    MerkleNode* current_node = root;

    while (level_size > 1) {
        size_t sibling_index;

        if (current_index % 2 == 0) {
            // 当前节点是左节点，兄弟在右边
            sibling_index = current_index + 1;
            proof.nodes[proof.count].is_left = 0;
        }
        else {
            // 当前节点是右节点，兄弟在左边
            sibling_index = current_index - 1;
            proof.nodes[proof.count].is_left = 1;
        }

        // 保存兄弟哈希 (实际实现需要访问兄弟节点)
        // 这里简化处理，实际需要树结构支持
        memcpy(proof.nodes[proof.count].hash,
            current_node->left->hash, SM3_DIGEST_SIZE);
        proof.count++;

        // 移动到父节点
        current_index /= 2;
        level_size = (level_size + 1) / 2;
    }

    return proof;
}

// 验证存在性证明
int verify_existence_proof(const uint8_t* leaf_hash, const uint8_t* root_hash,
    const MerkleProof* proof, size_t index, size_t total_leaves) {
    uint8_t computed_hash[SM3_DIGEST_SIZE];
    memcpy(computed_hash, leaf_hash, SM3_DIGEST_SIZE);

    size_t current_index = index;

    for (size_t i = 0; i < proof->count; i++) {
        uint8_t buffer[1 + SM3_DIGEST_SIZE * 2];
        buffer[0] = 0x01; // 内部节点前缀

        if (proof->nodes[i].is_left) {
            // 兄弟在左边
            memcpy(buffer + 1, proof->nodes[i].hash, SM3_DIGEST_SIZE);
            memcpy(buffer + 1 + SM3_DIGEST_SIZE, computed_hash, SM3_DIGEST_SIZE);
        }
        else {
            // 兄弟在右边
            memcpy(buffer + 1, computed_hash, SM3_DIGEST_SIZE);
            memcpy(buffer + 1 + SM3_DIGEST_SIZE, proof->nodes[i].hash, SM3_DIGEST_SIZE);
        }

        SM3(buffer, sizeof(buffer), computed_hash);
        current_index /= 2;
    }

    return memcmp(computed_hash, root_hash, SM3_DIGEST_SIZE) == 0;
}

// 生成不存在性证明
MerkleProof generate_absence_proof(MerkleNode* root, size_t index, size_t total_leaves) {
    // 不存在性证明需要两个相邻叶子的存在性证明
    MerkleProof proof = { NULL, 0 };
    size_t max_proof_size = MAX_LEVELS * 2;
    proof.nodes = malloc(max_proof_size * sizeof(ProofNode));

    // 找到前驱和后继叶子
    size_t prev_index = (index > 0) ? index - 1 : 0;
    size_t next_index = (index < total_leaves - 1) ? index + 1 : total_leaves - 1;

    // 生成前驱和后继的存在性证明
    MerkleProof prev_proof = generate_existence_proof(root, prev_index, total_leaves);
    MerkleProof next_proof = generate_existence_proof(root, next_index, total_leaves);

    // 合并证明
    memcpy(proof.nodes, prev_proof.nodes, prev_proof.count * sizeof(ProofNode));
    proof.count = prev_proof.count;

    memcpy(proof.nodes + proof.count, next_proof.nodes, next_proof.count * sizeof(ProofNode));
    proof.count += next_proof.count;

    // 添加额外信息：前驱和后继的位置
    // 实际实现需要更复杂的逻辑

    free(prev_proof.nodes);
    free(next_proof.nodes);
    return proof;
}

int main() {
    // 1. 生成10万叶子节点
    MerkleNode** leaves = malloc(LEAF_COUNT * sizeof(MerkleNode*));
    for (size_t i = 0; i < LEAF_COUNT; i++) {
        char data[32];
        snprintf(data, sizeof(data), "Leaf %zu", i);
        leaves[i] = create_leaf((uint8_t*)data, strlen(data));
    }

    // 2. 构建Merkle树
    MerkleNode* root = build_merkle_tree(leaves, LEAF_COUNT);
    printf("Merkle Root: ");
    for (int i = 0; i < SM3_DIGEST_SIZE; i++) {
        printf("%02x", root->hash[i]);
    }
    printf("\n");

    // 3. 生成存在性证明 (叶子50000)
    size_t target_index = 50000;
    MerkleProof existence_proof = generate_existence_proof(root, target_index, LEAF_COUNT);

    // 4. 验证存在性证明
    int valid = verify_existence_proof(
        leaves[target_index]->hash,
        root->hash,
        &existence_proof,
        target_index,
        LEAF_COUNT
    );

    printf("Existence proof %s\n", valid ? "valid" : "invalid");

    // 5. 生成不存在性证明 (叶子100000)
    size_t absent_index = LEAF_COUNT; // 超出范围
    MerkleProof absence_proof = generate_absence_proof(root, absent_index, LEAF_COUNT);

    // 6. 验证不存在性证明 (简化处理)
    // 实际实现需要验证相邻叶子的位置和哈希关系

    // 清理内存
    free(existence_proof.nodes);
    free(absence_proof.nodes);

    return 0;
}